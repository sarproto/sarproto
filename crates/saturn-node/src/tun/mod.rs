//! Platform-independent TUN packet I/O and user-space L3/L4 TCP/UDP/ICMP stack.

pub mod os_tun;
pub mod stack;

use std::io;
use std::sync::Arc;

/// Abstract packet source/sink shared across Windows Wintun, Unix `tun_fd`, iOS
/// `NEPacketTunnelFlow` callbacks, and in-memory unit tests.
pub trait PacketIo: Send + Sync + 'static {
    /// Receive the next raw IPv4/IPv6 packet (`None` on clean shutdown).
    fn recv_packet(&self) -> io::Result<Option<Vec<u8>>>;
    /// Inject a raw IPv4/IPv6 packet back into the OS network stack.
    fn send_packet(&self, packet: &[u8]) -> io::Result<()>;
    /// Unblock any pending `recv_packet` and release OS resources.
    fn shutdown(&self);
}

pub type PacketOutFn = Arc<dyn Fn(&[u8]) + Send + Sync>;

/// Callback-backed `PacketIo` for iOS `NEPacketTunnelFlow` (no raw TUN fd needed).
pub struct CallbackPacketIo {
    rx: std::sync::Mutex<std::sync::mpsc::Receiver<Vec<u8>>>,
    tx: std::sync::mpsc::SyncSender<Vec<u8>>,
    on_outbound: PacketOutFn,
    closed: std::sync::atomic::AtomicBool,
}

impl CallbackPacketIo {
    pub fn new(on_outbound: PacketOutFn) -> Arc<Self> {
        let (tx, rx) = std::sync::mpsc::sync_channel(512);
        Arc::new(Self {
            rx: std::sync::Mutex::new(rx),
            tx,
            on_outbound,
            closed: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Push an inbound IP packet captured by the platform VPN extension into Saturn.
    pub fn push_inbound(&self, packet: Vec<u8>) -> bool {
        if self.closed.load(std::sync::atomic::Ordering::Relaxed) {
            return false;
        }
        self.tx.try_send(packet).is_ok()
    }
}

impl PacketIo for CallbackPacketIo {
    fn recv_packet(&self) -> io::Result<Option<Vec<u8>>> {
        if self.closed.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(None);
        }
        let guard = self.rx.lock().unwrap();
        match guard.recv_timeout(std::time::Duration::from_millis(100)) {
            Ok(pkt) => Ok(Some(pkt)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Ok(Some(Vec::new())),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Ok(None),
        }
    }

    fn send_packet(&self, packet: &[u8]) -> io::Result<()> {
        if !self.closed.load(std::sync::atomic::Ordering::Relaxed) {
            (self.on_outbound)(packet);
        }
        Ok(())
    }

    fn shutdown(&self) {
        self.closed
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
}
