//! TOML / JSON configuration schemas for `saturn-server` and `saturn-client`.

use std::path::{Path, PathBuf};

use saturn_core::auth::decode_hex_32;
use saturn_core::session::DevicePolicy;
use saturn_core::uri::{SaturnUri, TransportMode};
use serde::{Deserialize, Serialize};

fn default_true() -> bool {
    true
}
fn default_listen_udp() -> String {
    "0.0.0.0:443".into()
}
fn default_alpn_quic() -> Vec<String> {
    vec!["h3".into(), "saturn/1".into()]
}
fn default_alpn_tcp() -> Vec<String> {
    vec!["h2".into(), "http/1.1".into()]
}
fn default_sni() -> String {
    "localhost".into()
}
fn default_decoy_mode() -> String {
    "static".into()
}
fn default_server_header() -> String {
    "nginx".into()
}
fn default_status_code() -> u16 {
    200
}
fn default_dns_upstreams() -> Vec<String> {
    vec!["1.1.1.1:53".into(), "8.8.8.8:53".into()]
}
fn default_max_connections() -> usize {
    2048
}
fn default_connect_timeout_ms() -> u64 {
    10_000
}
fn default_idle_timeout_secs() -> u64 {
    60
}
fn default_keepalive_secs() -> u64 {
    10
}
fn default_max_skew_ms() -> u64 {
    120_000
}
fn default_transport_str() -> String {
    "auto".into()
}
fn default_socks_listen() -> String {
    "127.0.0.1:1080".into()
}
fn default_http_listen() -> String {
    "127.0.0.1:8080".into()
}
fn default_tun_name() -> String {
    "Saturn".into()
}
fn default_tun_mtu() -> u16 {
    1350
}
fn default_tun_ipv4() -> String {
    "172.20.2.13/32".into()
}
fn default_tun_dns() -> Vec<String> {
    vec!["1.1.1.1".into(), "1.0.0.1".into()]
}
fn default_events_mode() -> String {
    "text".into()
}
fn default_stats_interval_ms() -> u64 {
    1000
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_listen_udp")]
    pub listen_udp: String,
    #[serde(default)]
    pub listen_tcp: Option<String>,
    #[serde(default = "default_true")]
    pub stealth: bool,
    #[serde(default = "default_alpn_quic")]
    pub alpn_quic: Vec<String>,
    #[serde(default = "default_alpn_tcp")]
    pub alpn_tcp: Vec<String>,
    #[serde(default)]
    pub tls: TlsSection,
    #[serde(default)]
    pub decoy: DecoyConfig,
    #[serde(default)]
    pub egress: EgressConfig,
    #[serde(default)]
    pub metrics: MetricsConfig,
    #[serde(default)]
    pub devices_file: Option<PathBuf>,
    #[serde(default)]
    pub devices: Vec<DeviceConfig>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen_udp: default_listen_udp(),
            listen_tcp: None,
            stealth: true,
            alpn_quic: default_alpn_quic(),
            alpn_tcp: default_alpn_tcp(),
            tls: TlsSection::default(),
            decoy: DecoyConfig::default(),
            egress: EgressConfig::default(),
            metrics: MetricsConfig::default(),
            devices_file: None,
            devices: Vec::new(),
        }
    }
}

pub type DeviceEntry = ([u8; 32], DevicePolicy);

impl ServerConfig {
    pub fn load(path: &Path) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let raw = std::fs::read_to_string(path)?;
        let cfg: Self = toml::from_str(&raw)?;
        Ok(cfg)
    }

    pub fn effective_tcp_listen(&self) -> Option<String> {
        self.listen_tcp
            .clone()
            .or_else(|| Some(self.listen_udp.clone()))
    }

    pub fn load_all_devices(
        &self,
        base_dir: Option<&Path>,
    ) -> Result<Vec<DeviceEntry>, Box<dyn std::error::Error + Send + Sync>> {
        let mut raw_list = self.devices.clone();
        if let Some(ref df) = self.devices_file {
            let resolved = if df.is_absolute() {
                df.clone()
            } else if let Some(base) = base_dir {
                base.join(df)
            } else {
                df.clone()
            };
            if resolved.exists() {
                let text = std::fs::read_to_string(&resolved)?;
                let parsed: DevicesFile = toml::from_str(&text)?;
                raw_list.extend(parsed.devices);
            }
        }
        let mut out = Vec::with_capacity(raw_list.len());
        for d in raw_list {
            let pubkey = decode_hex_32(&d.public_key)
                .map_err(|e| format!("invalid device public_key for '{}': {e}", d.name))?;
            saturn_core::auth::verifying_key_from_bytes(pubkey)
                .map_err(|_| format!("invalid Ed25519 key for device '{}'", d.name))?;
            out.push((
                pubkey,
                DevicePolicy {
                    name: d.name,
                    enabled: d.enabled,
                    max_sessions: d.max_sessions,
                    quota_bytes: d.quota_bytes,
                    expires_at_ms: d.expires_at_ms,
                },
            ));
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DevicesFile {
    #[serde(default)]
    pub devices: Vec<DeviceConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceConfig {
    #[serde(default)]
    pub name: String,
    pub public_key: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub max_sessions: u32,
    #[serde(default)]
    pub quota_bytes: Option<u64>,
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsSection {
    #[serde(default)]
    pub cert_path: Option<PathBuf>,
    #[serde(default)]
    pub key_path: Option<PathBuf>,
    #[serde(default)]
    pub server_key_file: Option<PathBuf>,
    #[serde(default)]
    pub cert_out: Option<PathBuf>,
    #[serde(default = "default_sni")]
    pub sni: String,
}

impl Default for TlsSection {
    fn default() -> Self {
        Self {
            cert_path: None,
            key_path: None,
            server_key_file: None,
            cert_out: None,
            sni: default_sni(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecoyConfig {
    #[serde(default = "default_decoy_mode")]
    pub mode: String,
    #[serde(default)]
    pub upstream: Option<String>,
    #[serde(default = "default_server_header")]
    pub server_header: String,
    #[serde(default = "default_status_code")]
    pub status_code: u16,
    #[serde(default)]
    pub body: Option<String>,
}

impl Default for DecoyConfig {
    fn default() -> Self {
        Self {
            mode: default_decoy_mode(),
            upstream: None,
            server_header: default_server_header(),
            status_code: default_status_code(),
            body: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressConfig {
    #[serde(default)]
    pub allow_private: bool,
    #[serde(default)]
    pub socks5_upstream: Option<String>,
    #[serde(default = "default_dns_upstreams")]
    pub dns_upstreams: Vec<String>,
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
    #[serde(default = "default_max_skew_ms")]
    pub max_skew_ms: u64,
}

impl Default for EgressConfig {
    fn default() -> Self {
        Self {
            allow_private: false,
            socks5_upstream: None,
            dns_upstreams: default_dns_upstreams(),
            max_connections: default_max_connections(),
            connect_timeout_ms: default_connect_timeout_ms(),
            idle_timeout_secs: default_idle_timeout_secs(),
            max_skew_ms: default_max_skew_ms(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MetricsConfig {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub auth_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ClientConfig {
    #[serde(default)]
    pub server: ClientServerConfig,
    #[serde(default)]
    pub listener: ClientListenersConfig,
    #[serde(default)]
    pub telemetry: TelemetryConfig,
}

impl ClientConfig {
    pub fn load(path: &Path) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let raw = std::fs::read_to_string(path)?;
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext == "json" || raw.trim_start().starts_with('{') {
            Ok(serde_json::from_str(&raw)?)
        } else {
            Ok(toml::from_str(&raw)?)
        }
    }

    pub fn from_json(raw: &str) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Ok(serde_json::from_str(raw)?)
    }

    pub fn from_uri(uri: &SaturnUri) -> Self {
        Self {
            server: ClientServerConfig {
                addresses: uri.addresses.clone(),
                sni: uri.sni.clone(),
                pin_sha256: uri.pin_sha256.clone(),
                pin_cert_file: None,
                use_webpki: uri.pin_sha256.is_none(),
                device_key: uri.device_key.clone(),
                device_key_file: None,
                enroll_grant: uri.enroll_grant.clone(),
                transport: uri.transport.as_str().to_string(),
                stealth: uri.stealth,
                padding: uri.padding,
                keepalive_secs: default_keepalive_secs(),
                idle_timeout_secs: default_idle_timeout_secs(),
            },
            listener: ClientListenersConfig::default(),
            telemetry: TelemetryConfig::default(),
        }
    }

    pub fn transport_mode(
        &self,
    ) -> Result<TransportMode, Box<dyn std::error::Error + Send + Sync>> {
        Ok(TransportMode::parse(&self.server.transport)?)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientServerConfig {
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default = "default_sni")]
    pub sni: String,
    #[serde(default)]
    pub pin_sha256: Option<String>,
    #[serde(default)]
    pub pin_cert_file: Option<PathBuf>,
    #[serde(default)]
    pub use_webpki: bool,
    #[serde(default)]
    pub device_key: Option<String>,
    #[serde(default)]
    pub device_key_file: Option<PathBuf>,
    #[serde(default)]
    pub enroll_grant: Option<String>,
    #[serde(default = "default_transport_str")]
    pub transport: String,
    #[serde(default = "default_true")]
    pub stealth: bool,
    #[serde(default = "default_true")]
    pub padding: bool,
    #[serde(default = "default_keepalive_secs")]
    pub keepalive_secs: u64,
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
}

impl Default for ClientServerConfig {
    fn default() -> Self {
        Self {
            addresses: Vec::new(),
            sni: default_sni(),
            pin_sha256: None,
            pin_cert_file: None,
            use_webpki: false,
            device_key: None,
            device_key_file: None,
            enroll_grant: None,
            transport: default_transport_str(),
            stealth: true,
            padding: true,
            keepalive_secs: default_keepalive_secs(),
            idle_timeout_secs: default_idle_timeout_secs(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ClientListenersConfig {
    #[serde(default)]
    pub socks: SocksListenerConfig,
    #[serde(default)]
    pub http: HttpListenerConfig,
    #[serde(default)]
    pub tun: TunListenerConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocksListenerConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_socks_listen")]
    pub listen: String,
    #[serde(default = "default_true")]
    pub enable_udp: bool,
}

impl Default for SocksListenerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: default_socks_listen(),
            enable_udp: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpListenerConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_http_listen")]
    pub listen: String,
}

impl Default for HttpListenerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: default_http_listen(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunListenerConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_tun_name")]
    pub device_name: String,
    #[serde(default = "default_tun_mtu")]
    pub mtu: u16,
    #[serde(default = "default_tun_ipv4")]
    pub ipv4: String,
    #[serde(default)]
    pub ipv6: Option<String>,
    #[serde(default = "default_tun_dns")]
    pub dns: Vec<String>,
    #[serde(default)]
    pub included_routes: Vec<String>,
    #[serde(default)]
    pub excluded_routes: Vec<String>,
    #[serde(default)]
    pub kill_switch: bool,
}

impl Default for TunListenerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            device_name: default_tun_name(),
            mtu: default_tun_mtu(),
            ipv4: default_tun_ipv4(),
            ipv6: None,
            dns: default_tun_dns(),
            included_routes: vec!["0.0.0.0/0".into()],
            excluded_routes: Vec::new(),
            kill_switch: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryConfig {
    #[serde(default = "default_events_mode")]
    pub events: String,
    #[serde(default = "default_stats_interval_ms")]
    pub stats_interval_ms: u64,
    #[serde(default)]
    pub stdin_shutdown: bool,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            events: default_events_mode(),
            stats_interval_ms: default_stats_interval_ms(),
            stdin_shutdown: false,
        }
    }
}
