//! LegacyShield gateway: a pair of bump-in-the-wire proxies that protect
//! Modbus TCP and DNP3 (over TCP) links with NAPQES v8, without any change to
//! the master (SCADA / DCS / HMI) or the field device (PLC / RTU / IED).
//!
//! ```text
//!  master ──plain──► client-side GW ══ NAPQES tunnel (TCP) ══► server-side GW ──plain──► PLC
//!         ◄─────────                ◄═════════════════════════                ◄─────────
//! ```
//!
//! # Connection model
//!
//! Each master connection to the client-side gateway gets its **own
//! persistent tunnel connection**, and the server-side gateway opens one
//! persistent connection to the field device for it. Traffic flows in both
//! directions on the same connections (requests, responses, and unsolicited
//! DNP3 messages). Nothing is opened per frame, and `TCP_NODELAY` is set on
//! every socket, so the only added latency is the sealing and opening work
//! plus the extra bytes on the wire.
//!
//! When a tunnel opens, each gateway contributes a 16-byte random nonce and
//! both derive a channel id that is bound into every frame (see
//! [`crate::ot_frame`]). Frames are sealed per device and per direction with
//! strictly increasing sequence numbers.
//!
//! # Failure behaviour (fail-closed)
//!
//! - No session key yet, tunnel unreachable, or field device unreachable: the
//!   master's TCP connection is closed. The master sees the same thing as a
//!   cable fault and applies its own retry / alarm logic; the PLC applies its
//!   own communication-loss behaviour.
//! - A frame that fails authentication, replay or direction checks is
//!   dropped (never forwarded) and reported to the SIEM.
//! - A malformed plaintext frame from either end closes that connection.
//!
//! # Lowest-noise operation
//!
//! NAPQES pads each sealed frame to a power-of-two bucket (minimum 16 bytes)
//! and its ciphertext is `160 × bucket + 368` bytes. The gateway seals the
//! most compact form of each frame (Modbus: transaction id, unit id and PDU;
//! DNP3: link header fields and user data, CRCs removed) so that common polls
//! stay in the smallest buckets. See the LegacyShield product documentation
//! for poll-design guidance.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Deserializer};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{sleep, timeout};

use crate::kem::KemSuite;
use crate::kem_exchange::{self, KemEventSink, LskPolicy, Psk};
use crate::ot_frame::{
    parse_envelope_header, unwrap_pdu, wrap_pdu, Direction, FileKeyStore, FrameError, KeyStore,
    OtAad, ProtocolId, SequenceCounter, SessionKeyStore, CHANNEL_ID_SIZE, ENVELOPE_HEADER_SIZE,
};
use crate::protocols::{dnp3, modbus};
use crate::NapqesKey;

/// Tunnel hello magic.
const HELLO_MAGIC: &[u8; 4] = b"LSH2";
const NONCE_SIZE: usize = 16;
const HELLO_SIZE: usize = 4 + 1 + NONCE_SIZE;
/// Size of a tunnel-opening key-possession proof (HMAC-SHA256).
const PROOF_SIZE: usize = 32;
/// Connect and hello timeout for tunnel and field-device connections.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// TCP keepalive on long-lived tunnel and field connections.
const KEEPALIVE: Duration = Duration::from_secs(30);
/// Largest NAPQES blob the gateway accepts: bucket 1,024 (well above the
/// largest Modbus or DNP3 frame, which need bucket 512 at most).
pub const MAX_BLOB: usize = 160 * 1024 + 368;

// ─── Configuration ───────────────────────────────────────────────────────────

/// Which end of the link this gateway sits on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Next to the master (SCADA / DCS / HMI). Accepts plaintext connections,
    /// opens tunnels, and is the KEM initiator. Alias: `ingress`.
    Client,
    /// Next to the field device (PLC / RTU / IED). Accepts tunnels, opens
    /// plaintext connections to the device, and is the KEM responder.
    /// Alias: `egress`.
    Server,
}

impl<'de> Deserialize<'de> for Role {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        match s.as_str() {
            "client" | "client-side" | "ingress" => Ok(Role::Client),
            "server" | "server-side" | "egress" => Ok(Role::Server),
            other => Err(serde::de::Error::custom(format!(
                "role must be \"client\" or \"server\", got \"{}\"", other
            ))),
        }
    }
}

/// `gateway_config.json` schema. See the product specification for a full
/// reference; unknown fields are rejected so that typos fail at start-up.
#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    #[serde(alias = "mode")]
    pub role: Role,
    /// Protocols to carry: any of `"modbus"`, `"dnp3"`.
    #[serde(default = "default_protocols")]
    pub protocols: Vec<String>,
    /// UDP address of a CEF/syslog receiver. Empty disables SIEM export.
    #[serde(default)]
    pub siem_addr: String,

    // Client side
    #[serde(default = "default_modbus_listen")]
    pub modbus_listen: String,
    #[serde(default = "default_dnp3_listen")]
    pub dnp3_listen: String,
    #[serde(default)]
    pub modbus_tunnel_peer: String,
    #[serde(default)]
    pub dnp3_tunnel_peer: String,

    // Server side
    #[serde(default = "default_modbus_tunnel_listen")]
    pub modbus_tunnel_listen: String,
    #[serde(default = "default_dnp3_tunnel_listen")]
    pub dnp3_tunnel_listen: String,
    #[serde(default)]
    pub modbus_target: String,
    #[serde(default)]
    pub dnp3_target: String,

    // Key management: KEM (recommended) ...
    /// Client side: address of the server-side KEM listener.
    #[serde(default)]
    pub kem_peer_addr: String,
    /// Server side: KEM listen address.
    #[serde(default)]
    pub kem_listen_addr: String,
    /// Seconds between re-keys (client side). 0 = start-up only.
    #[serde(default = "default_rekey")]
    pub kem_rekey_interval_secs: u64,
    /// Commissioning PSK as hex (at least 32 bytes). Prefer `kem_psk_file`.
    #[serde(default)]
    pub kem_psk_hex: String,
    /// File containing the commissioning PSK as hex.
    #[serde(default)]
    pub kem_psk_file: String,
    /// Server side: FrodoKEM parameter set offered in the key exchange, one
    /// of `"FrodoKEM-640-SHAKE"`, `"FrodoKEM-976-SHAKE"`,
    /// `"FrodoKEM-1344-SHAKE"` (case-insensitive). Default: 1344.
    #[serde(default = "default_kem_suite")]
    pub kem_suite: String,
    /// Client side: parameter sets accepted from the server. Any other suite
    /// is refused and reported as `KEM_SUITE_REJECTED`. Default: 1344 only.
    #[serde(default = "default_kem_accept_suites")]
    pub kem_accept_suites: Vec<String>,
    /// Upper bound on one key exchange, in seconds. One FrodoKEM-1344
    /// exchange moves about 43 KB, so raise this on links slower than about
    /// 64 kbit/s. Default: 15.
    #[serde(default = "default_kem_exchange_timeout")]
    pub kem_exchange_timeout_secs: u64,

    // ... or pre-shared NAPQES keys.
    #[serde(default)]
    pub key_store_path: String,
}

fn default_protocols() -> Vec<String> { vec!["modbus".into()] }
fn default_modbus_listen() -> String { "0.0.0.0:502".into() }
fn default_dnp3_listen() -> String { "0.0.0.0:20000".into() }
fn default_modbus_tunnel_listen() -> String { "0.0.0.0:5502".into() }
fn default_dnp3_tunnel_listen() -> String { "0.0.0.0:25000".into() }
fn default_rekey() -> u64 { 3600 }
fn default_kem_suite() -> String { kem_exchange::DEFAULT_SUITE.name().into() }
fn default_kem_accept_suites() -> Vec<String> { vec![kem_exchange::DEFAULT_SUITE.name().into()] }
fn default_kem_exchange_timeout() -> u64 { kem_exchange::DEFAULT_EXCHANGE_TIMEOUT.as_secs() }

fn parse_suite(name: &str) -> Result<KemSuite, String> {
    KemSuite::from_name(name).ok_or_else(|| {
        let valid: Vec<&str> = KemSuite::ALL.iter().map(|s| s.name()).collect();
        format!("unknown KEM suite \"{}\" (valid: {})", name, valid.join(", "))
    })
}

impl GatewayConfig {
    fn uses_kem(&self) -> bool {
        match self.role {
            Role::Client => !self.kem_peer_addr.is_empty(),
            Role::Server => !self.kem_listen_addr.is_empty(),
        }
    }

    /// Key-exchange policy from `kem_suite`, `kem_accept_suites` and
    /// `kem_exchange_timeout_secs`.
    pub fn lsk_policy(&self) -> Result<LskPolicy, String> {
        let offer = parse_suite(&self.kem_suite)?;
        let mut accept = Vec::new();
        for name in &self.kem_accept_suites {
            let s = parse_suite(name)?;
            if !accept.contains(&s) {
                accept.push(s);
            }
        }
        if accept.is_empty() {
            return Err("kem_accept_suites must name at least one suite".into());
        }
        if self.kem_exchange_timeout_secs == 0 {
            return Err("kem_exchange_timeout_secs must be at least 1".into());
        }
        Ok(LskPolicy { offer, accept, timeout: Duration::from_secs(self.kem_exchange_timeout_secs) })
    }

    fn load_psk(&self) -> Result<Psk, String> {
        match (self.kem_psk_hex.is_empty(), self.kem_psk_file.is_empty()) {
            (false, true) => Psk::from_hex(&self.kem_psk_hex),
            (true, false) => {
                let text = std::fs::read_to_string(&self.kem_psk_file)
                    .map_err(|e| format!("cannot read kem_psk_file '{}': {}", self.kem_psk_file, e))?;
                Psk::from_hex(&text)
            }
            (true, true) => Err("KEM mode requires kem_psk_file or kem_psk_hex (commissioning PSK)".into()),
            (false, false) => Err("set only one of kem_psk_file and kem_psk_hex".into()),
        }
    }

    fn protocols(&self) -> Result<Vec<ProtocolId>, String> {
        let mut out = Vec::new();
        for p in &self.protocols {
            out.push(match p.as_str() {
                "modbus" => ProtocolId::ModbusTcp,
                "dnp3" => ProtocolId::Dnp3,
                other => return Err(format!("unknown protocol \"{}\"", other)),
            });
        }
        if out.is_empty() {
            return Err("no protocols configured".into());
        }
        Ok(out)
    }
}

// ─── SIEM ────────────────────────────────────────────────────────────────────

/// CEF-over-UDP event exporter.
pub struct Siem {
    sock: UdpSocket,
    addr: SocketAddr,
}

impl Siem {
    pub async fn connect(addr: &str) -> Result<Self, String> {
        let addr = tokio::net::lookup_host(addr).await
            .map_err(|e| format!("SIEM address '{}': {}", addr, e))?
            .next()
            .ok_or_else(|| format!("SIEM address '{}' did not resolve", addr))?;
        let bind = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let sock = UdpSocket::bind(bind).await.map_err(|e| format!("SIEM socket: {}", e))?;
        Ok(Self { sock, addr })
    }

    pub async fn emit(&self, event_id: &str, severity: u8, extension: &str) {
        let rt = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
        let msg = format!(
            "CEF:0|EPINeon|LegacyShieldGateway|2.0|{}|{}|{}|rt={} {}\n",
            event_id, event_id.replace('_', " "), severity, rt, extension
        );
        let _ = self.sock.send_to(msg.as_bytes(), self.addr).await;
    }
}

// ─── Gateway ─────────────────────────────────────────────────────────────────

/// Shared state of one running gateway.
pub struct Gateway {
    keys: Arc<dyn KeyStore>,
    siem: Option<Arc<Siem>>,
}

impl Gateway {
    pub fn new(keys: Arc<dyn KeyStore>, siem: Option<Arc<Siem>>) -> Arc<Self> {
        Arc::new(Self { keys, siem })
    }

    async fn event(&self, id: &str, severity: u8, ext: String) {
        eprintln!("[ls_gateway] {} {}", id, ext);
        if let Some(s) = &self.siem {
            s.emit(id, severity, &ext).await;
        }
    }

    async fn frame_event(&self, e: &FrameError, peer: SocketAddr) {
        let (id, sev) = match e {
            FrameError::AuthenticationFailed { .. } => ("AUTH_FAIL", 7),
            FrameError::ReplayDetected { .. } => ("REPLAY", 7),
            FrameError::DirectionMismatch { .. } => ("REFLECTION", 7),
            FrameError::MalformedEnvelope(_) => ("PARSE_ERR", 5),
            FrameError::CryptoError(_) => ("CRYPTO_ERR", 5),
        };
        self.event(id, sev, format!("src={} msg={}", peer, e)).await;
    }

    // ── Client side ─────────────────────────────────────────────────────────

    /// Accept master connections on `listener` and tunnel each one to
    /// `tunnel_peer`. Runs until the listener fails.
    pub async fn serve_client(
        self: Arc<Self>,
        listener:    TcpListener,
        protocol:    ProtocolId,
        tunnel_peer: String,
    ) -> std::io::Result<()> {
        loop {
            let (master, peer) = listener.accept().await?;
            let gw = Arc::clone(&self);
            let tp = tunnel_peer.clone();
            tokio::spawn(async move {
                if let Err(e) = Arc::clone(&gw).client_connection(master, peer, protocol, &tp).await {
                    gw.event("TUNNEL_DOWN", 4, format!("proto={} master={} reason={}", protocol.as_str(), peer, e)).await;
                }
            });
        }
    }

    async fn client_connection(
        self: Arc<Self>,
        master:      TcpStream,
        peer:        SocketAddr,
        protocol:    ProtocolId,
        tunnel_peer: &str,
    ) -> Result<(), String> {
        tune(&master);
        // Fail closed: no key, no tunnel.
        let link_key = self.keys.link_key().ok_or("no session key yet")?;
        let mut tunnel = timeout(CONNECT_TIMEOUT, TcpStream::connect(tunnel_peer)).await
            .map_err(|_| format!("tunnel connect to {} timed out", tunnel_peer))?
            .map_err(|e| format!("tunnel connect to {}: {}", tunnel_peer, e))?;
        tune(&tunnel);

        // 1. hello, 2. server nonce
        let nonce_c = random_nonce();
        let mut hello = Vec::with_capacity(HELLO_SIZE);
        hello.extend_from_slice(HELLO_MAGIC);
        hello.push(protocol as u8);
        hello.extend_from_slice(&nonce_c);
        tunnel.write_all(&hello).await.map_err(|e| format!("tunnel hello: {}", e))?;
        let mut reply = [0u8; HELLO_SIZE];
        timeout(CONNECT_TIMEOUT, tunnel.read_exact(&mut reply)).await
            .map_err(|_| "tunnel hello timed out".to_string())?
            .map_err(|e| format!("tunnel hello: {}", e))?;
        if &reply[..4] != HELLO_MAGIC {
            return Err("peer is not a LegacyShield gateway".into());
        }
        if reply[4] != 0 {
            return Err(format!("server side refused the tunnel (status {})", reply[4]));
        }
        let channel = channel_id(protocol, &nonce_c, &reply[5..]);

        // 3. prove key possession, 4. server status + server proof
        tunnel.write_all(&tunnel_proof(&link_key, &channel, b"client")).await
            .map_err(|e| format!("tunnel proof: {}", e))?;
        let mut status = [0u8; 1 + PROOF_SIZE];
        timeout(CONNECT_TIMEOUT, tunnel.read_exact(&mut status)).await
            .map_err(|_| "tunnel open timed out".to_string())?
            .map_err(|e| format!("tunnel open: {}", e))?;
        if !verify_tunnel_proof(&self.keys.link_keys(), &channel, b"server", &status[1..]) {
            self.event("TUNNEL_AUTH_FAIL", 8, format!(
                "proto={} peer={} msg=server side did not prove key possession",
                protocol.as_str(), tunnel_peer)).await;
            return Ok(());
        }
        if status[0] != 0 {
            return Err(format!("server side could not reach the field device (status {})", status[0]));
        }
        self.pump(master, tunnel, peer, protocol, channel, Role::Client).await;
        Ok(())
    }

    // ── Server side ─────────────────────────────────────────────────────────

    /// Accept tunnels on `listener` and connect each one to the field device
    /// at `target`. Runs until the listener fails.
    pub async fn serve_server(
        self: Arc<Self>,
        listener: TcpListener,
        protocol: ProtocolId,
        target:   String,
    ) -> std::io::Result<()> {
        loop {
            let (tunnel, peer) = listener.accept().await?;
            let gw = Arc::clone(&self);
            let t = target.clone();
            tokio::spawn(async move {
                if let Err(e) = Arc::clone(&gw).server_connection(tunnel, peer, protocol, &t).await {
                    gw.event("TUNNEL_DOWN", 4, format!("proto={} tunnel={} reason={}", protocol.as_str(), peer, e)).await;
                }
            });
        }
    }

    /// Server side of the tunnel opening. The field device is contacted only
    /// after the peer has proved that it holds the current link key, so an
    /// unauthenticated host cannot make the gateway open (and exhaust) the
    /// device's TCP connection slots.
    async fn server_connection(
        self: Arc<Self>,
        mut tunnel: TcpStream,
        peer:       SocketAddr,
        protocol:   ProtocolId,
        target:     &str,
    ) -> Result<(), String> {
        tune(&tunnel);
        let mut hello = [0u8; HELLO_SIZE];
        timeout(CONNECT_TIMEOUT, tunnel.read_exact(&mut hello)).await
            .map_err(|_| "tunnel hello timed out".to_string())?
            .map_err(|e| format!("tunnel hello: {}", e))?;
        if &hello[..4] != HELLO_MAGIC || hello[4] != protocol as u8 {
            return Err("bad tunnel hello (wrong magic or protocol)".into());
        }
        let mut reply = Vec::with_capacity(HELLO_SIZE);
        reply.extend_from_slice(HELLO_MAGIC);
        let link_key = match self.keys.link_key() {
            Some(k) => k,
            None => {
                reply.push(1);
                reply.extend_from_slice(&[0u8; NONCE_SIZE]);
                let _ = tunnel.write_all(&reply).await;
                return Err("no session key yet".into());
            }
        };
        let nonce_s = random_nonce();
        reply.push(0);
        reply.extend_from_slice(&nonce_s);
        tunnel.write_all(&reply).await.map_err(|e| format!("tunnel hello reply: {}", e))?;
        let channel = channel_id(protocol, &hello[5..], &nonce_s);

        let mut proof = [0u8; PROOF_SIZE];
        timeout(CONNECT_TIMEOUT, tunnel.read_exact(&mut proof)).await
            .map_err(|_| "tunnel proof timed out".to_string())?
            .map_err(|e| format!("tunnel proof: {}", e))?;
        if !verify_tunnel_proof(&self.keys.link_keys(), &channel, b"client", &proof) {
            self.event("TUNNEL_AUTH_FAIL", 8, format!(
                "proto={} src={} msg=peer did not prove key possession; field device not contacted",
                protocol.as_str(), peer)).await;
            return Ok(());
        }

        let mut status = Vec::with_capacity(1 + PROOF_SIZE);
        let field = match timeout(CONNECT_TIMEOUT, TcpStream::connect(target)).await {
            Ok(Ok(s)) => s,
            other => {
                status.push(1);
                status.extend_from_slice(&tunnel_proof(&link_key, &channel, b"server"));
                let _ = tunnel.write_all(&status).await;
                return Err(match other {
                    Ok(Err(e)) => format!("field device {}: {}", target, e),
                    _ => format!("field device {} connect timed out", target),
                });
            }
        };
        tune(&field);
        status.push(0);
        status.extend_from_slice(&tunnel_proof(&link_key, &channel, b"server"));
        tunnel.write_all(&status).await.map_err(|e| format!("tunnel open: {}", e))?;
        self.pump(field, tunnel, peer, protocol, channel, Role::Server).await;
        Ok(())
    }

    // ── Both sides ──────────────────────────────────────────────────────────

    /// Move frames both ways between the plaintext socket and the tunnel until
    /// either side closes or a fatal error occurs.
    async fn pump(
        self: Arc<Self>,
        plain:    TcpStream,
        tunnel:   TcpStream,
        peer:     SocketAddr,
        protocol: ProtocolId,
        channel:  [u8; CHANNEL_ID_SIZE],
        role:     Role,
    ) {
        let (send_dir, recv_dir) = match role {
            Role::Client => (Direction::Request, Direction::Response),
            Role::Server => (Direction::Response, Direction::Request),
        };
        let counters = Arc::new(SequenceCounter::new());
        let (plain_r, plain_w) = plain.into_split();
        let (tun_r, tun_w) = tunnel.into_split();

        let seal = {
            let gw = Arc::clone(&self);
            let counters = Arc::clone(&counters);
            async move { gw.seal_loop(plain_r, tun_w, protocol, channel, send_dir, &counters, peer).await }
        };
        let open = {
            let gw = Arc::clone(&self);
            let counters = Arc::clone(&counters);
            async move { gw.open_loop(tun_r, plain_w, protocol, channel, recv_dir, &counters, peer).await }
        };
        // Whichever direction ends first tears the whole connection down.
        tokio::select! {
            r = seal => if let Err(e) = r { self.event("CONN_CLOSED", 3, format!("proto={} peer={} reason={}", protocol.as_str(), peer, e)).await; },
            r = open => if let Err(e) = r { self.event("CONN_CLOSED", 3, format!("proto={} peer={} reason={}", protocol.as_str(), peer, e)).await; },
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn seal_loop<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
        &self,
        mut plain:  R,
        mut tunnel: W,
        protocol:   ProtocolId,
        channel:    [u8; CHANNEL_ID_SIZE],
        direction:  Direction,
        counters:   &SequenceCounter,
        peer:       SocketAddr,
    ) -> Result<(), String> {
        loop {
            let (device_id, sealed_form) = match read_plain_frame(&mut plain, protocol).await {
                Ok(Some(f)) => f,
                Ok(None) => return Ok(()), // clean close
                Err(e) => {
                    self.event("PARSE_ERR", 5, format!("proto={} src={} {}", protocol.as_str(), peer, e)).await;
                    return Err(e);
                }
            };
            let key = match self.keys.load(device_id) {
                Ok(k) => k,
                Err(e) => {
                    self.event("KEY_MISSING", 7, format!("proto={} deviceId=0x{:x} {}", protocol.as_str(), device_id, e)).await;
                    continue;
                }
            };
            let seq = counters.next_seq(direction, protocol, device_id);
            let aad = OtAad { direction, protocol, channel, device_id, seq };
            let env = wrap_pdu(&sealed_form, aad, &key).map_err(|e| e.to_string())?;
            tunnel.write_all(&env).await.map_err(|e| format!("tunnel write: {}", e))?;
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn open_loop<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
        &self,
        mut tunnel: R,
        mut plain:  W,
        protocol:   ProtocolId,
        channel:    [u8; CHANNEL_ID_SIZE],
        expected:   Direction,
        counters:   &SequenceCounter,
        peer:       SocketAddr,
    ) -> Result<(), String> {
        let mut buf = vec![0u8; ENVELOPE_HEADER_SIZE];
        loop {
            buf.truncate(ENVELOPE_HEADER_SIZE);
            match tunnel.read_exact(&mut buf[..ENVELOPE_HEADER_SIZE]).await {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(format!("tunnel read: {}", e)),
            }
            let h = match parse_envelope_header(&buf) {
                Ok(h) if h.blob_len <= MAX_BLOB && h.protocol == protocol => h,
                Ok(h) => {
                    let e = format!("envelope rejected (protocol {} / {} bytes)", h.protocol.as_str(), h.blob_len);
                    self.event("PARSE_ERR", 5, format!("src={} {}", peer, e)).await;
                    return Err(e); // stream can no longer be trusted to be in sync
                }
                Err(e) => {
                    self.frame_event(&e, peer).await;
                    return Err(e.to_string());
                }
            };
            buf.resize(ENVELOPE_HEADER_SIZE + h.blob_len, 0);
            tunnel.read_exact(&mut buf[ENVELOPE_HEADER_SIZE..]).await
                .map_err(|e| format!("tunnel read: {}", e))?;

            let keys = self.keys.recv_keys(h.device_id);
            let sealed_form = match unwrap_pdu(&buf, expected, &channel, &keys, counters) {
                Ok((h, p, gap)) => {
                    if gap > 0 {
                        // Frames are numbered without gaps over a reliable TCP
                        // stream: a gap means frames were deleted in transit.
                        self.event("FRAME_GAP", 6, format!(
                            "proto={} deviceId=0x{:x} seq={} src={} msg={} frame(s) missing before this one",
                            protocol.as_str(), h.device_id, h.seq, peer, gap)).await;
                    }
                    p
                }
                Err(e) => {
                    self.frame_event(&e, peer).await;
                    continue; // drop: never forward unauthenticated data
                }
            };
            let wire = match rebuild_plain_frame(protocol, &sealed_form, h.device_id) {
                Ok(w) => w,
                Err(e) => {
                    self.event("PARSE_ERR", 5, format!("proto={} src={} {}", protocol.as_str(), peer, e)).await;
                    continue;
                }
            };
            plain.write_all(&wire).await.map_err(|e| format!("plain write: {}", e))?;
        }
    }
}

// ─── Protocol framing ────────────────────────────────────────────────────────

/// Read one complete plaintext frame and return `(device_id, sealed_form)`.
/// `Ok(None)` means the peer closed the connection cleanly between frames.
pub async fn read_plain_frame<R: AsyncRead + Unpin>(
    r:        &mut R,
    protocol: ProtocolId,
) -> Result<Option<(u64, Vec<u8>)>, String> {
    match protocol {
        ProtocolId::ModbusTcp => {
            let mut hdr = [0u8; modbus::MBAP_HEADER_SIZE];
            if !read_first(r, &mut hdr).await? {
                return Ok(None);
            }
            let (h, rest) = modbus::parse_mbap(&hdr).map_err(|e| e.to_string())?;
            let mut pdu = vec![0u8; rest];
            r.read_exact(&mut pdu).await.map_err(|e| format!("Modbus read: {}", e))?;
            Ok(Some((h.unit_id as u64, modbus::seal_form(&h, &pdu))))
        }
        ProtocolId::Dnp3 => {
            let mut frame = vec![0u8; dnp3::DLL_HEADER_SIZE];
            if !read_first(r, &mut frame).await? {
                return Ok(None);
            }
            let h = dnp3::parse_header(&frame).map_err(|e| e.to_string())?;
            let total = dnp3::total_frame_len(h.length).ok_or("bad DNP3 LENGTH")?;
            frame.resize(total, 0);
            r.read_exact(&mut frame[dnp3::DLL_HEADER_SIZE..]).await.map_err(|e| format!("DNP3 read: {}", e))?;
            let (h, sealed) = dnp3::strip(&frame).map_err(|e| e.to_string())?;
            Ok(Some((h.source as u64, sealed)))
        }
    }
}

/// Rebuild the plaintext wire frame from an authenticated sealed form and
/// check that it belongs to the device named in the (authenticated) header.
pub fn rebuild_plain_frame(protocol: ProtocolId, sealed: &[u8], device_id: u64) -> Result<Vec<u8>, String> {
    let (dev, wire) = match protocol {
        ProtocolId::ModbusTcp => {
            let (h, adu) = modbus::rebuild_from_sealed(sealed).map_err(|e| e.to_string())?;
            (h.unit_id as u64, adu)
        }
        ProtocolId::Dnp3 => {
            let src = dnp3::sealed_source(sealed).ok_or("DNP3 sealed form too short")?;
            (src as u64, dnp3::rebuild(sealed).map_err(|e| e.to_string())?)
        }
    };
    if dev != device_id {
        return Err(format!("device id mismatch: header 0x{:x}, frame 0x{:x}", device_id, dev));
    }
    Ok(wire)
}

/// `read_exact`, except that EOF before the first byte returns `Ok(false)`.
async fn read_first<R: AsyncRead + Unpin>(r: &mut R, buf: &mut [u8]) -> Result<bool, String> {
    let mut got = 0;
    while got < buf.len() {
        let n = r.read(&mut buf[got..]).await.map_err(|e| format!("read: {}", e))?;
        if n == 0 {
            return if got == 0 { Ok(false) } else { Err("connection closed mid-frame".into()) };
        }
        got += n;
    }
    Ok(true)
}

/// Proof that the sender holds the current link key, bound to one tunnel
/// connection (`channel`) and one role, so it cannot be replayed into another
/// connection or reflected back.
fn tunnel_proof(key: &NapqesKey, channel: &[u8; CHANNEL_ID_SIZE], role: &[u8]) -> [u8; PROOF_SIZE] {
    let mut m = tunnel_mac(key);
    m.update(b"LSH2 open");
    m.update(channel);
    m.update(role);
    m.finalize().into_bytes().into()
}

fn verify_tunnel_proof(keys: &[Arc<NapqesKey>], channel: &[u8; CHANNEL_ID_SIZE], role: &[u8], proof: &[u8]) -> bool {
    keys.iter().any(|k| {
        let mut m = tunnel_mac(k);
        m.update(b"LSH2 open");
        m.update(channel);
        m.update(role);
        m.verify_slice(proof).is_ok() // constant-time comparison
    })
}

/// HMAC keyed with a tunnel-opening subkey of the link key's `sk`, separated
/// from every frame-protection use of that key.
fn tunnel_mac(key: &NapqesKey) -> Hmac<Sha256> {
    let mut sub = <Hmac<Sha256> as Mac>::new_from_slice(key.sk()).expect("HMAC accepts any key length");
    sub.update(b"LSH2 tunnel-auth subkey");
    let subkey = sub.finalize().into_bytes();
    <Hmac<Sha256> as Mac>::new_from_slice(&subkey).expect("HMAC accepts any key length")
}

fn random_nonce() -> [u8; NONCE_SIZE] {
    let mut n = [0u8; NONCE_SIZE];
    rand::rngs::OsRng.fill_bytes(&mut n);
    n
}

fn channel_id(protocol: ProtocolId, nonce_c: &[u8], nonce_s: &[u8]) -> [u8; CHANNEL_ID_SIZE] {
    let mut h = Sha256::new();
    h.update(b"LSH2 channel");
    h.update([protocol as u8]);
    h.update(nonce_c);
    h.update(nonce_s);
    let d = h.finalize();
    let mut out = [0u8; CHANNEL_ID_SIZE];
    out.copy_from_slice(&d[..CHANNEL_ID_SIZE]);
    out
}

/// `TCP_NODELAY` (no Nagle batching of small control frames) and keepalive.
fn tune(s: &TcpStream) {
    let _ = s.set_nodelay(true);
    let ka = socket2::TcpKeepalive::new().with_time(KEEPALIVE);
    let _ = socket2::SockRef::from(s).set_tcp_keepalive(&ka);
}

// ─── Start-up ────────────────────────────────────────────────────────────────

/// Start a gateway from its configuration and run it until a listener fails.
///
/// In KEM mode, listeners start only once the first authenticated session
/// key is installed (fail-closed); the wait is unbounded and logged.
pub async fn run(config: GatewayConfig) -> Result<(), String> {
    let protocols = config.protocols()?;
    let siem = if config.siem_addr.is_empty() { None } else { Some(Arc::new(Siem::connect(&config.siem_addr).await?)) };

    let mut tasks = tokio::task::JoinSet::new();
    let keys: Arc<dyn KeyStore> = if config.uses_kem() {
        let psk = Arc::new(config.load_psk()?);
        let policy = config.lsk_policy()?;
        let store = Arc::new(SessionKeyStore::new());
        let events: Option<KemEventSink> = siem.clone().map(|s| {
            let sink: KemEventSink = Arc::new(move |id, detail| {
                let s = Arc::clone(&s);
                tokio::spawn(async move { s.emit(id, 8, &format!("msg={}", detail)).await });
            });
            sink
        });
        match config.role {
            Role::Client => {
                let accepted: Vec<&str> = policy.accept.iter().map(|s| s.name()).collect();
                eprintln!("[ls_gateway] keys: FrodoKEM ({}) + X25519 + PSK-authenticated exchange with {} (rekey every {}s)",
                    accepted.join(" | "), config.kem_peer_addr, config.kem_rekey_interval_secs);
                if let Some(low) = policy.accept.iter().find(|s| s.nist_level() < 3) {
                    eprintln!("[ls_gateway] warning: {} (NIST level {}) is accepted; keep it only while \
                               migrating older gateways", low, low.nist_level());
                }
                tasks.spawn(kem_exchange::run_initiator_loop(
                    config.kem_peer_addr.clone(), config.kem_rekey_interval_secs,
                    psk, Arc::clone(&store), policy, events));
            }
            Role::Server => {
                let l = TcpListener::bind(&config.kem_listen_addr).await
                    .map_err(|e| format!("KEM listen {}: {}", config.kem_listen_addr, e))?;
                eprintln!("[ls_gateway] keys: {} + X25519 + PSK-authenticated exchange, listening on {}",
                    policy.offer, config.kem_listen_addr);
                if policy.offer.nist_level() < 3 {
                    eprintln!("[ls_gateway] warning: offering {} (NIST level {}); keep it only while \
                               migrating older gateways", policy.offer, policy.offer.nist_level());
                }
                tasks.spawn(kem_exchange::run_responder_loop(l, psk, Arc::clone(&store), policy, events));
            }
        }
        let mut waited = 0u64;
        while !store.is_ready() {
            sleep(Duration::from_millis(100)).await;
            waited += 1;
            if waited.is_multiple_of(100) {
                eprintln!("[ls_gateway] waiting for the first authenticated key exchange ({}s)", waited / 10);
            }
        }
        store
    } else {
        if config.key_store_path.is_empty() {
            return Err("configure either KEM (kem_peer_addr / kem_listen_addr + PSK) or key_store_path".into());
        }
        eprintln!("[ls_gateway] keys: pre-shared NAPQES keys from {}", config.key_store_path);
        Arc::new(FileKeyStore::load_from_file(&config.key_store_path)?)
    };

    let gw = Gateway::new(keys, siem);
    let mut listeners: tokio::task::JoinSet<std::io::Result<()>> = tokio::task::JoinSet::new();
    for p in protocols {
        let (listen, other) = match (config.role, p) {
            (Role::Client, ProtocolId::ModbusTcp) => (&config.modbus_listen, &config.modbus_tunnel_peer),
            (Role::Client, ProtocolId::Dnp3) => (&config.dnp3_listen, &config.dnp3_tunnel_peer),
            (Role::Server, ProtocolId::ModbusTcp) => (&config.modbus_tunnel_listen, &config.modbus_target),
            (Role::Server, ProtocolId::Dnp3) => (&config.dnp3_tunnel_listen, &config.dnp3_target),
        };
        if other.is_empty() {
            return Err(format!("{}: missing {} for {:?} role", p.as_str(),
                if config.role == Role::Client { "tunnel peer" } else { "target" }, config.role));
        }
        let l = TcpListener::bind(listen).await.map_err(|e| format!("bind {}: {}", listen, e))?;
        eprintln!("[ls_gateway] {:?} side, {} on {} → {}", config.role, p.as_str(), listen, other);
        let g = Arc::clone(&gw);
        let other = other.clone();
        match config.role {
            Role::Client => listeners.spawn(g.serve_client(l, p, other)),
            Role::Server => listeners.spawn(g.serve_server(l, p, other)),
        };
    }
    match listeners.join_next().await {
        Some(Ok(Err(e))) => Err(format!("listener failed: {}", e)),
        Some(Err(e)) => Err(format!("listener task: {}", e)),
        _ => Ok(()),
    }
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_aliases() {
        let c: GatewayConfig = serde_json::from_str(r#"{"mode":"ingress","key_store_path":"k"}"#).unwrap();
        assert_eq!(c.role, Role::Client);
        let s: GatewayConfig = serde_json::from_str(r#"{"role":"egress","key_store_path":"k"}"#).unwrap();
        assert_eq!(s.role, Role::Server);
        assert!(serde_json::from_str::<GatewayConfig>(r#"{"role":"middle"}"#).is_err());
        assert!(serde_json::from_str::<GatewayConfig>(r#"{"role":"client","forward_addr":"x"}"#).is_err(),
            "unknown (pre-2.0) fields must be rejected");
    }

    fn cfg(extra: serde_json::Value) -> GatewayConfig {
        let mut v = serde_json::json!({"role": "client", "key_store_path": "k"});
        v.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn kem_policy_defaults_to_1344() {
        let p = cfg(serde_json::json!({})).lsk_policy().unwrap();
        assert_eq!(p, LskPolicy::default());
        assert_eq!(p.offer, KemSuite::Frodo1344Shake);
    }

    #[test]
    fn kem_policy_parses_names_and_timeout() {
        let p = cfg(serde_json::json!({
            "kem_suite": "frodokem-976-shake",
            "kem_accept_suites": ["FrodoKEM-976-SHAKE", "FrodoKEM-1344-SHAKE", "frodokem-1344-shake"],
            "kem_exchange_timeout_secs": 60,
        })).lsk_policy().unwrap();
        assert_eq!(p.offer, KemSuite::Frodo976Shake);
        assert_eq!(p.accept, vec![KemSuite::Frodo976Shake, KemSuite::Frodo1344Shake], "duplicates removed");
        assert_eq!(p.timeout, Duration::from_secs(60));
    }

    #[test]
    fn kem_policy_rejects_bad_values() {
        let err = cfg(serde_json::json!({"kem_suite": "FrodoKEM-1344-AES"})).lsk_policy().unwrap_err();
        assert!(err.contains("unknown KEM suite") && err.contains("FrodoKEM-1344-SHAKE"), "{}", err);
        assert!(cfg(serde_json::json!({"kem_accept_suites": ["ML-KEM-768"]})).lsk_policy().is_err());
        assert!(cfg(serde_json::json!({"kem_accept_suites": []})).lsk_policy().is_err());
        assert!(cfg(serde_json::json!({"kem_exchange_timeout_secs": 0})).lsk_policy().is_err());
    }

    #[test]
    fn device_id_mismatch_is_rejected() {
        let sealed = [0x00, 0x01, 0x05, 0x03, 0x00, 0x00, 0x00, 0x01]; // unit 5
        assert!(rebuild_plain_frame(ProtocolId::ModbusTcp, &sealed, 5).is_ok());
        assert!(rebuild_plain_frame(ProtocolId::ModbusTcp, &sealed, 6).is_err());
    }

    #[tokio::test]
    async fn modbus_frames_split_across_reads_are_reassembled() {
        let adu = [0x12, 0x34, 0, 0, 0, 6, 1, 3, 0, 0, 0, 2];
        let (mut a, mut b) = tokio::io::duplex(64);
        tokio::spawn(async move {
            for chunk in adu.chunks(5) {
                a.write_all(chunk).await.unwrap();
                sleep(Duration::from_millis(5)).await;
            }
        });
        let (dev, sealed) = read_plain_frame(&mut b, ProtocolId::ModbusTcp).await.unwrap().unwrap();
        assert_eq!(dev, 1);
        assert_eq!(sealed, vec![0x12, 0x34, 1, 3, 0, 0, 0, 2]);
        assert!(read_plain_frame(&mut b, ProtocolId::ModbusTcp).await.unwrap().is_none());
    }
}
