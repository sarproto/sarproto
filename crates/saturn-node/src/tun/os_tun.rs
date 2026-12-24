//! OS-specific TUN adapters: Windows Wintun (`wintun.dll`) and Unix raw `tun_fd`.

use std::io;
use std::sync::Arc;

use crate::tun::PacketIo;

/// Wrap a raw Unix file descriptor (Android `VpnService.establish().detachFd()`, Linux `/dev/net/tun`,
/// or macOS `utun`).
#[cfg(unix)]
pub struct TunFdPacketIo {
    fd: std::os::unix::io::RawFd,
    closed: std::sync::atomic::AtomicBool,
}

#[cfg(unix)]
impl TunFdPacketIo {
    /// Takes ownership of `fd` and closes it on drop.
    pub fn from_raw_fd(fd: std::os::unix::io::RawFd) -> Arc<Self> {
        Arc::new(Self {
            fd,
            closed: std::sync::atomic::AtomicBool::new(false),
        })
    }
}

#[cfg(unix)]
impl PacketIo for TunFdPacketIo {
    fn recv_packet(&self) -> io::Result<Option<Vec<u8>>> {
        if self.closed.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(None);
        }
        let mut buf = vec![0u8; 2048];
        let n = unsafe { libc::read(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock || err.kind() == io::ErrorKind::Interrupted {
                std::thread::sleep(std::time::Duration::from_millis(2));
                return Ok(Some(Vec::new()));
            }
            return Ok(None);
        }
        if n == 0 {
            return Ok(None);
        }
        buf.truncate(n as usize);
        Ok(Some(buf))
    }

    fn send_packet(&self, packet: &[u8]) -> io::Result<()> {
        if self.closed.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(());
        }
        let n = unsafe {
            libc::write(
                self.fd,
                packet.as_ptr() as *const libc::c_void,
                packet.len(),
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn shutdown(&self) {
        if !self.closed.swap(true, std::sync::atomic::Ordering::Relaxed) {
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

#[cfg(unix)]
impl Drop for TunFdPacketIo {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Windows Wintun-backed `PacketIo`. Loads `wintun.dll` from the executable directory or PATH.
#[cfg(windows)]
pub struct WintunPacketIo {
    session: Arc<wintun::Session>,
    _adapter: Arc<wintun::Adapter>,
    closed: std::sync::atomic::AtomicBool,
    device_name: String,
}

#[cfg(windows)]
impl WintunPacketIo {
    pub fn open(
        device_name: &str,
        ipv4: &str,
        mtu: u16,
        dns: &[String],
        server_ips: &[std::net::IpAddr],
    ) -> io::Result<Arc<Self>> {
        // Prefer wintun.dll next to the running binary.
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()));
        let dll_path = exe_dir
            .as_ref()
            .map(|d| d.join("wintun.dll"))
            .filter(|p| p.exists())
            .unwrap_or_else(|| std::path::PathBuf::from("wintun.dll"));

        let wintun_lib = unsafe { wintun::load_from_path(&dll_path) }.map_err(|e| {
            io::Error::new(io::ErrorKind::NotFound, format!("wintun load failed: {e}"))
        })?;

        let adapter = wintun::Adapter::create(&wintun_lib, device_name, "Saturn", None)
            .or_else(|_| wintun::Adapter::open(&wintun_lib, device_name))
            .map_err(|e| io::Error::other(format!("wintun adapter error: {e}")))?;

        let session = Arc::new(
            adapter
                .start_session(wintun::MAX_RING_CAPACITY)
                .map_err(|e| io::Error::other(format!("wintun session error: {e}")))?,
        );

        let ip_only = ipv4.split('/').next().unwrap_or("172.20.2.13");
        let _ = std::process::Command::new("netsh")
            .args([
                "interface",
                "ip",
                "set",
                "address",
                &format!("name=\"{device_name}\""),
                "static",
                ip_only,
                "255.255.255.255",
            ])
            .status();
        let _ = std::process::Command::new("netsh")
            .args([
                "interface",
                "ipv4",
                "set",
                "subinterface",
                device_name,
                &format!("mtu={mtu}"),
                "store=active",
            ])
            .status();
        if let Some(primary_dns) = dns.first() {
            let _ = std::process::Command::new("netsh")
                .args([
                    "interface",
                    "ip",
                    "set",
                    "dns",
                    &format!("name=\"{device_name}\""),
                    "static",
                    primary_dns,
                    "primary",
                ])
                .status();
        }
        // Install split default route excluding VPN server IPs.
        let excluded: Vec<saturn_core::routing::Cidr> = server_ips
            .iter()
            .filter_map(|ip| match ip {
                std::net::IpAddr::V4(v4) => saturn_core::routing::Cidr::v4(u32::from(*v4), 32).ok(),
                _ => None,
            })
            .collect();
        let default_v4 = vec!["0.0.0.0/0".parse().unwrap()];
        let routes = saturn_core::routing::exclude_cidrs(&default_v4, &excluded);
        for r in routes {
            if let Ok(idx) = adapter.get_adapter_index() {
                let _ = std::process::Command::new("route")
                    .args([
                        "add",
                        &r.to_string(),
                        "0.0.0.0",
                        "if",
                        &idx.to_string(),
                        "metric",
                        "5",
                    ])
                    .status();
            }
        }

        Ok(Arc::new(Self {
            session,
            _adapter: adapter,
            closed: std::sync::atomic::AtomicBool::new(false),
            device_name: device_name.to_string(),
        }))
    }
}

#[cfg(windows)]
impl PacketIo for WintunPacketIo {
    fn recv_packet(&self) -> io::Result<Option<Vec<u8>>> {
        if self.closed.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(None);
        }
        match self.session.receive_blocking() {
            Ok(pkt) => Ok(Some(pkt.bytes().to_vec())),
            Err(_) => {
                if self.closed.load(std::sync::atomic::Ordering::Relaxed) {
                    Ok(None)
                } else {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                    Ok(Some(Vec::new()))
                }
            }
        }
    }

    fn send_packet(&self, packet: &[u8]) -> io::Result<()> {
        if self.closed.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(());
        }
        let mut wp = self
            .session
            .allocate_send_packet(packet.len() as u16)
            .map_err(|e| io::Error::other(e.to_string()))?;
        wp.bytes_mut().copy_from_slice(packet);
        self.session.send_packet(wp);
        Ok(())
    }

    fn shutdown(&self) {
        if !self.closed.swap(true, std::sync::atomic::Ordering::Relaxed) {
            let _ = self.session.shutdown();
            let _ = &self.device_name;
        }
    }
}
