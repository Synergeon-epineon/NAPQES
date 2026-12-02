//! OT framing layer — NAPQES v8 AEAD wrapper for industrial protocol PDUs
//! (envelope format 2, used by the LegacyShield gateway).
//!
//! Every PDU is sealed as:
//!
//! ```text
//! NAPQES_v8_ciphertext(latin1(pdu), aad = OtAad::to_bytes())
//! aad (35 bytes) = format(1) = 0x02 || direction(1) || protocol_id(1)
//!                  || channel_id(16) || device_id(8 BE) || seq(8 BE)
//! ```
//!
//! **CVF-V5-7 / CVF-V5-4:** frames are sealed with the v8 block format under
//! a validated [`NapqesKey`] (prime tuple plus an independent `sk`). The PDU
//! bytes are carried as the codepoints `U+0000..U+00FF` (`latin1`), which
//! `unwrap_pdu` maps back and rejects anything above `U+00FF`.
//!
//! What the AAD binds, and why:
//!
//! - `direction`: request (client-side to server-side) or response. A
//!   captured request cannot be reflected back as a response, or the reverse.
//! - `channel_id`: 16 bytes agreed per tunnel connection from a nonce chosen
//!   by each gateway. Frames recorded on one connection fail authentication on
//!   any other, so a whole session cannot be replayed into a new connection.
//! - `device_id`, `seq`: per-device, per-direction strictly increasing
//!   sequence numbers, so replay and reordering inside a connection are
//!   rejected.
//!
//! # Wire format of the outer OT envelope (format 2)
//!
//! ```text
//! [2 bytes] envelope magic   : 0x4E51 ("NQ")
//! [1 byte]  format|direction : 0x20 | Direction as u8
//! [1 byte]  protocol_id      : ProtocolId as u8
//! [8 bytes] device_id        : u64 big-endian
//! [8 bytes] seq              : u64 big-endian
//! [4 bytes] napqes_len       : u32 big-endian, length of following NAPQES blob
//! [N bytes] napqes_blob      : output of encrypt_bytes_v8_key()
//! ```
//!
//! The envelope fields are NOT encrypted (they are visible to the network
//! operator for routing and SIEM event correlation), but they are bound into
//! the NAPQES AAD, so any modification is detected by the authentication tag.
//! The channel id is not sent per frame: both gateways hold it for the life of
//! the connection.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::{decrypt_bytes_v8_key, encrypt_bytes_v8_key, NapqesKey, SK_SIZE};

// ─── Protocol identifiers ─────────────────────────────────────────────────────

/// Industrial protocol carried inside the OT envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum ProtocolId {
    ModbusTcp = 0x01,
    Dnp3      = 0x02,
}

impl ProtocolId {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(ProtocolId::ModbusTcp),
            0x02 => Some(ProtocolId::Dnp3),
            _    => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ProtocolId::ModbusTcp => "MODBUS",
            ProtocolId::Dnp3      => "DNP3",
        }
    }
}

/// Direction of a frame across the gateway pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Direction {
    /// Client-side gateway (near the master / SCADA / DCS) to server-side
    /// gateway (near the PLC / outstation).
    Request  = 0x01,
    /// Server-side to client-side.
    Response = 0x02,
}

impl Direction {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Direction::Request),
            0x02 => Some(Direction::Response),
            _    => None,
        }
    }
}

/// Length of the per-connection channel id bound into every frame's AAD.
pub const CHANNEL_ID_SIZE: usize = 16;

// ─── AAD ─────────────────────────────────────────────────────────────────────

/// Envelope / AAD format version.
pub const ENVELOPE_FORMAT: u8 = 0x02;
/// Size of [`OtAad::to_bytes`].
pub const AAD_SIZE: usize = 3 + CHANNEL_ID_SIZE + 8 + 8;

/// Authenticated Additional Data bound into every NAPQES frame.
#[derive(Debug, Clone, Copy)]
pub struct OtAad {
    pub direction: Direction,
    pub protocol:  ProtocolId,
    pub channel:   [u8; CHANNEL_ID_SIZE],
    pub device_id: u64,
    pub seq:       u64,
}

impl OtAad {
    pub fn to_bytes(&self) -> [u8; AAD_SIZE] {
        let mut out = [0u8; AAD_SIZE];
        out[0] = ENVELOPE_FORMAT;
        out[1] = self.direction as u8;
        out[2] = self.protocol as u8;
        out[3..19].copy_from_slice(&self.channel);
        out[19..27].copy_from_slice(&self.device_id.to_be_bytes());
        out[27..35].copy_from_slice(&self.seq.to_be_bytes());
        out
    }
}

// ─── Envelope magic ───────────────────────────────────────────────────────────

pub const ENVELOPE_MAGIC: [u8; 2] = [0x4E, 0x51]; // "NQ"
/// magic(2) + format|direction(1) + protocol(1) + device(8) + seq(8) + len(4).
pub const ENVELOPE_HEADER_SIZE: usize = 2 + 1 + 1 + 8 + 8 + 4;

// ─── Errors ──────────────────────────────────────────────────────────────────

#[derive(Debug)]
pub enum FrameError {
    /// HMAC tag verification failed — frame is corrupt or tampered.
    AuthenticationFailed {
        device_id: u64,
        protocol:  ProtocolId,
        seq:       u64,
    },
    /// The received sequence number is not strictly greater than last seen.
    ReplayDetected {
        device_id: u64,
        protocol:  ProtocolId,
        seq:       u64,
        last_seen: u64,
    },
    /// The envelope header is malformed (truncated, wrong magic, etc.).
    MalformedEnvelope(String),
    /// The frame claims the wrong direction for this receiver (reflection).
    DirectionMismatch {
        device_id: u64,
        protocol:  ProtocolId,
        seq:       u64,
    },
    /// Underlying encryption or decryption error.
    CryptoError(String),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::AuthenticationFailed { device_id, protocol, seq } =>
                write!(f, "AUTH_FAIL device_id=0x{:x} proto={} seq={}", device_id, protocol.as_str(), seq),
            FrameError::ReplayDetected { device_id, protocol, seq, last_seen } =>
                write!(f, "REPLAY device_id=0x{:x} proto={} seq={} last_seen={}", device_id, protocol.as_str(), seq, last_seen),
            FrameError::MalformedEnvelope(s) => write!(f, "MALFORMED_ENVELOPE {}", s),
            FrameError::DirectionMismatch { device_id, protocol, seq } =>
                write!(f, "DIRECTION_MISMATCH device_id=0x{:x} proto={} seq={}", device_id, protocol.as_str(), seq),
            FrameError::CryptoError(s) => write!(f, "CRYPTO_ERROR {}", s),
        }
    }
}

// ─── Sequence counter + anti-replay ──────────────────────────────────────────

type DeviceKey = (Direction, ProtocolId, u64); // (direction, protocol, device_id)

/// Per-direction, per-device monotonic sequence counter.
///
/// The gateway keeps one instance per tunnel connection (the channel id in
/// the AAD separates connections). On wrap: increments and returns the next
/// value to use when sealing. On receive: rejects any seq ≤ last_seen.
pub struct SequenceCounter {
    send_state: Mutex<HashMap<DeviceKey, u64>>,
    recv_state: Mutex<HashMap<DeviceKey, u64>>,
}

impl SequenceCounter {
    pub fn new() -> Self {
        Self {
            send_state: Mutex::new(HashMap::new()),
            recv_state: Mutex::new(HashMap::new()),
        }
    }

    /// Return the next outgoing sequence number for (protocol, device_id).
    pub fn next_seq(&self, direction: Direction, protocol: ProtocolId, device_id: u64) -> u64 {
        let key = (direction, protocol, device_id);
        let mut state = self.send_state.lock().unwrap();
        let seq = state.entry(key).or_insert(0);
        *seq += 1;
        *seq
    }

    /// Validate an incoming sequence number. Returns `Ok(gap)` if the seq is
    /// strictly greater than the last seen value, where `gap` is the number of
    /// sequence numbers skipped (0 in normal operation), and updates the
    /// last-seen record.
    ///
    /// Inside one tunnel connection the sender uses every sequence number in
    /// order over a reliable TCP stream, so a non-zero gap means frames were
    /// deleted on the way (or dropped here after failing authentication).
    pub fn validate_recv(
        &self,
        direction: Direction,
        protocol:  ProtocolId,
        device_id: u64,
        seq:       u64,
    ) -> Result<u64, FrameError> {
        let key = (direction, protocol, device_id);
        let mut state = self.recv_state.lock().unwrap();
        let last = state.entry(key).or_insert(0);
        if seq <= *last {
            return Err(FrameError::ReplayDetected {
                device_id,
                protocol,
                seq,
                last_seen: *last,
            });
        }
        let gap = seq - *last - 1;
        *last = seq;
        Ok(gap)
    }
}

impl Default for SequenceCounter {
    fn default() -> Self { Self::new() }
}

// ─── Key store ───────────────────────────────────────────────────────────────

/// Map a device_id to its validated v8 key.
///
/// Keys are validated once, when the store loads or installs them, so the
/// per-frame path never runs key validation (CVF-29, CVF-V5-12).
pub trait KeyStore: Send + Sync {
    /// The key to seal outgoing frames with.
    fn load(&self, device_id: u64) -> Result<Arc<NapqesKey>, String>;

    /// Keys to try, in order, when opening an incoming frame. Defaults to the
    /// sealing key only; [`SessionKeyStore`] adds the keys that may still be in
    /// flight around a rekey, so a rekey never drops a frame.
    fn recv_keys(&self, device_id: u64) -> Vec<Arc<NapqesKey>> {
        self.load(device_id).into_iter().collect()
    }

    /// Whether the store can seal and open frames yet (a KEM-fed store is
    /// empty until the first authenticated exchange completes).
    fn is_ready(&self) -> bool {
        true
    }

    /// The link-wide key a gateway uses to prove, when opening a tunnel, that
    /// it belongs to this gateway pair. `None` until a key is available.
    fn link_key(&self) -> Option<Arc<NapqesKey>> {
        self.load(WILDCARD_DEVICE_ID).ok()
    }

    /// Link-wide keys accepted for that proof (includes keys in flight around
    /// a rekey).
    fn link_keys(&self) -> Vec<Arc<NapqesKey>> {
        self.recv_keys(WILDCARD_DEVICE_ID)
    }
}

/// Loads keys from a JSON file.
///
/// Expected format (CVF-V5-7: each entry is a complete v8 key):
/// ```json
/// {
///   "1": {"primes": [1000003, 1000033, 1000037, ...], "sk_hex": "<64 hex chars>"},
///   "2": {"primes": [1000099, 1000117, 1000121, ...], "sk_hex": "<64 hex chars>"}
/// }
/// ```
/// Keys are indexed by the decimal string representation of device_id. The
/// file holds secret key material: keep it out of version control.
pub struct FileKeyStore {
    data: HashMap<u64, Arc<NapqesKey>>,
}

#[derive(Deserialize)]
struct FileKeyEntry {
    primes: Vec<u64>,
    sk_hex: String,
}

fn parse_sk_hex(hex: &str) -> Result<[u8; SK_SIZE], String> {
    if hex.len() != 2 * SK_SIZE || !hex.is_ascii() {
        return Err(format!("sk_hex must be {} hex characters", 2 * SK_SIZE));
    }
    let mut sk = [0u8; SK_SIZE];
    for (i, b) in sk.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)
            .map_err(|_| "sk_hex is not valid hex".to_string())?;
    }
    Ok(sk)
}

impl FileKeyStore {
    pub fn load_from_file(path: &str) -> Result<Self, String> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("key store read '{}': {}", path, e))?;
        let raw: HashMap<String, FileKeyEntry> = serde_json::from_str(&content)
            .map_err(|e| format!("key store JSON parse '{}': {}", path, e))?;
        let mut data = HashMap::new();
        for (k, v) in raw {
            let id: u64 = k.parse()
                .map_err(|_| format!("key store: device id '{}' is not a u64", k))?;
            let sk = parse_sk_hex(&v.sk_hex)
                .map_err(|e| format!("key store: device {}: {}", id, e))?;
            let key = NapqesKey::new(v.primes, sk)
                .map_err(|e| format!("key store: device {}: {}", id, e))?;
            data.insert(id, Arc::new(key));
        }
        Ok(Self { data })
    }
}

impl KeyStore for FileKeyStore {
    fn load(&self, device_id: u64) -> Result<Arc<NapqesKey>, String> {
        self.data.get(&device_id)
            .cloned()
            .ok_or_else(|| format!("no key for device_id {}", device_id))
    }

    /// Both gateways load the same key file, so the key of the lowest device
    /// id is a deterministic link-wide key.
    fn link_key(&self) -> Option<Arc<NapqesKey>> {
        self.data.iter().min_by_key(|(id, _)| **id).map(|(_, k)| Arc::clone(k))
    }

    fn link_keys(&self) -> Vec<Arc<NapqesKey>> {
        self.link_key().into_iter().collect()
    }
}

// ─── Session key store (KEM-derived) ─────────────────────────────────────────

/// A thread-safe key store populated by the KEM key-establishment protocol.
///
/// Keys can be addressed per-device (`device_id`) or as a wildcard (`u64::MAX`)
/// that applies to all devices not explicitly registered.  The wildcard is the
/// typical case after a gateway-pair KEM exchange: one shared session key
/// covers all devices on the conduit.
///
/// # Key rotation without dropped frames
///
/// The two gateways cannot switch keys at the same instant, so for a short
/// time each side may receive frames sealed under the other side's key:
///
/// - The initiator registers the new key with [`set_pending`](Self::set_pending)
///   *before* it sends the KEM ciphertext, so it can already open frames the
///   responder seals under the new key. It promotes the key to current with
///   [`insert`](Self::insert) once the responder's key confirmation arrives.
/// - On every wildcard [`insert`](Self::insert) the outgoing key is kept as
///   *previous* for [`PREVIOUS_KEY_GRACE`], so frames already in flight under
///   the old key still open.
///
/// Sealing always uses the current key. [`KeyStore::recv_keys`] returns
/// current, pending, previous, in that order.
#[derive(Default)]
pub struct SessionKeyStore {
    inner: RwLock<SessionKeys>,
}

#[derive(Default)]
struct SessionKeys {
    current:  HashMap<u64, Arc<NapqesKey>>,
    pending:  Option<Arc<NapqesKey>>,
    previous: Option<(Arc<NapqesKey>, Instant)>,
}

/// Sentinel device_id meaning "apply to all devices" (wildcard).
pub const WILDCARD_DEVICE_ID: u64 = u64::MAX;

/// How long a replaced wildcard key is still accepted for incoming frames.
pub const PREVIOUS_KEY_GRACE: Duration = Duration::from_secs(30);

impl SessionKeyStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Install (or replace) the key for `device_id`.
    ///
    /// Use `WILDCARD_DEVICE_ID` to apply the key to every device not
    /// individually registered. Replacing the wildcard key keeps the old one
    /// acceptable for incoming frames for [`PREVIOUS_KEY_GRACE`] and clears any
    /// pending key.
    pub fn insert(&self, device_id: u64, key: NapqesKey) {
        let mut g = self.inner.write().unwrap();
        let old = g.current.insert(device_id, Arc::new(key));
        if device_id == WILDCARD_DEVICE_ID {
            if let Some(old) = old {
                g.previous = Some((old, Instant::now()));
            }
            g.pending = None;
        }
    }

    /// Register a key that the peer may already be sealing with but that this
    /// side does not seal with yet (see the type-level docs).
    pub fn set_pending(&self, key: NapqesKey) {
        self.inner.write().unwrap().pending = Some(Arc::new(key));
    }

    /// Promote the pending key to the current wildcard key, if there is one.
    pub fn promote_pending(&self) -> bool {
        let mut g = self.inner.write().unwrap();
        match g.pending.take() {
            Some(k) => {
                if let Some(old) = g.current.insert(WILDCARD_DEVICE_ID, k) {
                    g.previous = Some((old, Instant::now()));
                }
                true
            }
            None => false,
        }
    }

    /// Forget the pending key (the exchange that produced it failed).
    pub fn clear_pending(&self) {
        self.inner.write().unwrap().pending = None;
    }

    /// Return `true` if at least one current key (including wildcard) is loaded.
    pub fn is_ready(&self) -> bool {
        !self.inner.read().unwrap().current.is_empty()
    }
}

impl KeyStore for SessionKeyStore {
    fn load(&self, device_id: u64) -> Result<Arc<NapqesKey>, String> {
        let g = self.inner.read().unwrap();
        g.current.get(&device_id)
            .or_else(|| g.current.get(&WILDCARD_DEVICE_ID))
            .cloned()
            .ok_or_else(|| format!(
                "no session key for device_id {} (KEM exchange not yet completed?)", device_id
            ))
    }

    fn recv_keys(&self, device_id: u64) -> Vec<Arc<NapqesKey>> {
        let g = self.inner.read().unwrap();
        let mut out = Vec::with_capacity(3);
        if let Some(k) = g.current.get(&device_id).or_else(|| g.current.get(&WILDCARD_DEVICE_ID)) {
            out.push(Arc::clone(k));
        }
        if let Some(k) = &g.pending {
            out.push(Arc::clone(k));
        }
        if let Some((k, since)) = &g.previous {
            if since.elapsed() < PREVIOUS_KEY_GRACE {
                out.push(Arc::clone(k));
            }
        }
        out
    }

    fn is_ready(&self) -> bool {
        SessionKeyStore::is_ready(self)
    }
}

impl KeyStore for Arc<SessionKeyStore> {
    fn load(&self, device_id: u64) -> Result<Arc<NapqesKey>, String> {
        self.as_ref().load(device_id)
    }
    fn recv_keys(&self, device_id: u64) -> Vec<Arc<NapqesKey>> {
        self.as_ref().recv_keys(device_id)
    }
    fn is_ready(&self) -> bool {
        SessionKeyStore::is_ready(self.as_ref())
    }
}

// ─── Wrap / unwrap ────────────────────────────────────────────────────────────

/// Seal a raw PDU into an OT envelope with the v8 format (CVF-V5-7).
///
/// Returns the full envelope bytes (header + NAPQES blob) ready to write to
/// the tunnel connection.
pub fn wrap_pdu(pdu: &[u8], aad: OtAad, key: &NapqesKey) -> Result<Vec<u8>, FrameError> {
    let aad_bytes = aad.to_bytes();
    let latin1: String = pdu.iter().map(|&b| b as char).collect();
    let napqes_blob = encrypt_bytes_v8_key(&latin1, key, &aad_bytes)
        .map_err(FrameError::CryptoError)?;

    let mut envelope = Vec::with_capacity(ENVELOPE_HEADER_SIZE + napqes_blob.len());
    envelope.extend_from_slice(&ENVELOPE_MAGIC);
    envelope.push((ENVELOPE_FORMAT << 4) | aad.direction as u8);
    envelope.push(aad.protocol as u8);
    envelope.extend_from_slice(&aad.device_id.to_be_bytes());
    envelope.extend_from_slice(&aad.seq.to_be_bytes());
    envelope.extend_from_slice(&(napqes_blob.len() as u32).to_be_bytes());
    envelope.extend_from_slice(&napqes_blob);
    Ok(envelope)
}

/// Parsed (unauthenticated) envelope header.
#[derive(Debug, Clone, Copy)]
pub struct EnvelopeHeader {
    pub direction: Direction,
    pub protocol:  ProtocolId,
    pub device_id: u64,
    pub seq:       u64,
    pub blob_len:  usize,
}

/// Parse the 24-byte envelope header. Does not require the blob to be present.
pub fn parse_envelope_header(buf: &[u8]) -> Result<EnvelopeHeader, FrameError> {
    if buf.len() < ENVELOPE_HEADER_SIZE {
        return Err(FrameError::MalformedEnvelope(format!(
            "buffer too short: {} < {}", buf.len(), ENVELOPE_HEADER_SIZE
        )));
    }
    if buf[0..2] != ENVELOPE_MAGIC {
        return Err(FrameError::MalformedEnvelope(format!(
            "bad magic: {:02x}{:02x}", buf[0], buf[1]
        )));
    }
    if buf[2] >> 4 != ENVELOPE_FORMAT {
        return Err(FrameError::MalformedEnvelope(format!("unsupported envelope format {}", buf[2] >> 4)));
    }
    let direction = Direction::from_u8(buf[2] & 0x0F)
        .ok_or_else(|| FrameError::MalformedEnvelope(format!("bad direction 0x{:x}", buf[2] & 0x0F)))?;
    let protocol = ProtocolId::from_u8(buf[3])
        .ok_or_else(|| FrameError::MalformedEnvelope(format!("unknown protocol_id 0x{:02x}", buf[3])))?;
    Ok(EnvelopeHeader {
        direction,
        protocol,
        device_id: u64::from_be_bytes(buf[4..12].try_into().unwrap()),
        seq:       u64::from_be_bytes(buf[12..20].try_into().unwrap()),
        blob_len:  u32::from_be_bytes(buf[20..24].try_into().unwrap()) as usize,
    })
}

/// Unseal an OT envelope received on the tunnel identified by `channel`.
///
/// Rejects frames whose header claims a direction other than `expected`,
/// tries each key of `keys` in order (see [`KeyStore::recv_keys`]), and
/// rejects replays. Returns the header, the decrypted PDU bytes, and the
/// number of sequence numbers skipped since the previous accepted frame from
/// the same device and direction (see [`SequenceCounter::validate_recv`]).
pub fn unwrap_pdu(
    buf:      &[u8],
    expected: Direction,
    channel:  &[u8; CHANNEL_ID_SIZE],
    keys:     &[Arc<NapqesKey>],
    counters: &SequenceCounter,
) -> Result<(EnvelopeHeader, Vec<u8>, u64), FrameError> {
    let h = parse_envelope_header(buf)?;
    if buf.len() != ENVELOPE_HEADER_SIZE + h.blob_len {
        return Err(FrameError::MalformedEnvelope(format!(
            "blob length {} does not match buffer ({} bytes after header)",
            h.blob_len, buf.len() - ENVELOPE_HEADER_SIZE
        )));
    }
    if h.direction != expected {
        return Err(FrameError::DirectionMismatch { device_id: h.device_id, protocol: h.protocol, seq: h.seq });
    }
    let blob = &buf[ENVELOPE_HEADER_SIZE..];
    let aad = OtAad {
        direction: h.direction,
        protocol:  h.protocol,
        channel:   *channel,
        device_id: h.device_id,
        seq:       h.seq,
    };
    let aad_bytes = aad.to_bytes();

    let auth_failed = || FrameError::AuthenticationFailed { device_id: h.device_id, protocol: h.protocol, seq: h.seq };
    let latin1 = keys.iter()
        .find_map(|k| decrypt_bytes_v8_key(blob, k, &aad_bytes).ok())
        .ok_or_else(auth_failed)?;
    let pdu = latin1
        .chars()
        .map(|c| u8::try_from(c as u32).map_err(|_| auth_failed()))
        .collect::<Result<Vec<u8>, FrameError>>()?;
    // Only an authenticated seq may advance the replay window.
    let gap = counters.validate_recv(h.direction, h.protocol, h.device_id, h.seq)?;
    Ok((h, pdu, gap))
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    const CH: [u8; CHANNEL_ID_SIZE] = [0xA5; CHANNEL_ID_SIZE];
    const MODBUS_PDU: &[u8] = b"\x00\x01\x01\x03\x00\x00\x00\x0a"; // tid||unit||FC3

    fn test_key() -> NapqesKey {
        NapqesKey::new(
            vec![
                1_000_003, 1_000_033, 1_000_037, 1_000_039, 1_000_081,
                1_000_099, 1_000_117, 1_000_121, 1_000_133, 1_000_151,
            ],
            [0x11; SK_SIZE],
        )
        .unwrap()
    }

    fn other_key() -> NapqesKey {
        NapqesKey::new(
            vec![
                1_000_159, 1_000_171, 1_000_183, 1_000_187, 1_000_193,
                1_000_199, 1_000_211, 1_000_213, 1_000_231, 1_000_249,
            ],
            [0x22; SK_SIZE],
        )
        .unwrap()
    }

    fn aad(direction: Direction, protocol: ProtocolId, device_id: u64, seq: u64) -> OtAad {
        OtAad { direction, protocol, channel: CH, device_id, seq }
    }

    fn open(env: &[u8], dir: Direction, mk: fn() -> NapqesKey, c: &SequenceCounter) -> Result<Vec<u8>, FrameError> {
        unwrap_pdu(env, dir, &CH, &[Arc::new(mk())], c).map(|(_, p, _)| p)
    }

    #[test]
    fn wrap_unwrap_modbus_roundtrip_and_size() {
        let key = test_key();
        let c = SequenceCounter::new();
        let env = wrap_pdu(MODBUS_PDU, aad(Direction::Request, ProtocolId::ModbusTcp, 1, 1), &key).unwrap();
        // 8-byte sealed form: bucket 16, NAPQES blob 2,928 B + 24-byte header.
        assert_eq!(env.len(), ENVELOPE_HEADER_SIZE + 2928);
        assert_eq!(open(&env, Direction::Request, test_key, &c).unwrap(), MODBUS_PDU);
    }

    #[test]
    fn wrap_unwrap_dnp3_roundtrip() {
        let key = test_key();
        let c = SequenceCounter::new();
        let pdu = b"\xc4\x01\x00\x03\x00\xc0\x81\x00\x00";
        let env = wrap_pdu(pdu, aad(Direction::Response, ProtocolId::Dnp3, 3, 1), &key).unwrap();
        assert_eq!(open(&env, Direction::Response, test_key, &c).unwrap(), pdu.as_ref());
    }

    #[test]
    fn reflected_frame_rejected() {
        let key = test_key();
        let c = SequenceCounter::new();
        let env = wrap_pdu(MODBUS_PDU, aad(Direction::Request, ProtocolId::ModbusTcp, 1, 1), &key).unwrap();
        // The client side expects responses only.
        assert!(matches!(open(&env, Direction::Response, test_key, &c), Err(FrameError::DirectionMismatch { .. })));
        // Rewriting the direction nibble makes the tag fail instead.
        let mut flipped = env.clone();
        flipped[2] = (ENVELOPE_FORMAT << 4) | Direction::Response as u8;
        assert!(matches!(open(&flipped, Direction::Response, test_key, &c), Err(FrameError::AuthenticationFailed { .. })));
    }

    #[test]
    fn frame_from_other_channel_rejected() {
        let key = test_key();
        let c = SequenceCounter::new();
        let mut a = aad(Direction::Request, ProtocolId::ModbusTcp, 1, 1);
        a.channel = [0x5A; CHANNEL_ID_SIZE];
        let env = wrap_pdu(MODBUS_PDU, a, &key).unwrap();
        assert!(matches!(open(&env, Direction::Request, test_key, &c), Err(FrameError::AuthenticationFailed { .. })));
    }

    #[test]
    fn replay_rejected_and_directions_independent() {
        let key = test_key();
        let c = SequenceCounter::new();
        let e1 = wrap_pdu(MODBUS_PDU, aad(Direction::Request, ProtocolId::ModbusTcp, 1, 1), &key).unwrap();
        let e2 = wrap_pdu(MODBUS_PDU, aad(Direction::Request, ProtocolId::ModbusTcp, 1, 2), &key).unwrap();
        open(&e2, Direction::Request, test_key, &c).unwrap();
        assert!(matches!(open(&e1, Direction::Request, test_key, &c), Err(FrameError::ReplayDetected { .. })));
        assert!(matches!(open(&e2, Direction::Request, test_key, &c), Err(FrameError::ReplayDetected { .. })));
        // seq 1 in the other direction is still fresh.
        let r1 = wrap_pdu(MODBUS_PDU, aad(Direction::Response, ProtocolId::ModbusTcp, 1, 1), &key).unwrap();
        open(&r1, Direction::Response, test_key, &c).unwrap();
    }

    #[test]
    fn deleted_frames_are_reported_as_a_gap() {
        let key = test_key();
        let c = SequenceCounter::new();
        let keys = [Arc::new(test_key())];
        let env = |seq| wrap_pdu(MODBUS_PDU, aad(Direction::Request, ProtocolId::ModbusTcp, 1, seq), &key).unwrap();
        assert_eq!(unwrap_pdu(&env(1), Direction::Request, &CH, &keys, &c).unwrap().2, 0);
        assert_eq!(unwrap_pdu(&env(2), Direction::Request, &CH, &keys, &c).unwrap().2, 0);
        // Frames 3 and 4 deleted in transit.
        assert_eq!(unwrap_pdu(&env(5), Direction::Request, &CH, &keys, &c).unwrap().2, 2);
    }

    #[test]
    fn forged_high_seq_does_not_advance_replay_window() {
        let key = test_key();
        let c = SequenceCounter::new();
        let genuine = wrap_pdu(MODBUS_PDU, aad(Direction::Request, ProtocolId::ModbusTcp, 1, 1), &key).unwrap();
        let mut forged = genuine.clone();
        forged[12..20].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(matches!(open(&forged, Direction::Request, test_key, &c), Err(FrameError::AuthenticationFailed { .. })));
        assert_eq!(open(&genuine, Direction::Request, test_key, &c).unwrap(), MODBUS_PDU);
    }

    #[test]
    fn tampered_blob_and_device_id_rejected() {
        let key = test_key();
        let c = SequenceCounter::new();
        let env = wrap_pdu(MODBUS_PDU, aad(Direction::Request, ProtocolId::ModbusTcp, 1, 1), &key).unwrap();
        let mut t = env.clone();
        t[ENVELOPE_HEADER_SIZE] ^= 0x01;
        assert!(matches!(open(&t, Direction::Request, test_key, &c), Err(FrameError::AuthenticationFailed { .. })));
        let mut d = env.clone();
        d[4..12].copy_from_slice(&2u64.to_be_bytes());
        assert!(matches!(open(&d, Direction::Request, test_key, &c), Err(FrameError::AuthenticationFailed { .. })));
    }

    #[test]
    fn wrong_key_rejected_but_candidate_list_opens() {
        let c = SequenceCounter::new();
        let env = wrap_pdu(MODBUS_PDU, aad(Direction::Request, ProtocolId::ModbusTcp, 1, 1), &test_key()).unwrap();
        assert!(matches!(open(&env, Direction::Request, other_key, &c), Err(FrameError::AuthenticationFailed { .. })));
        let keys = [Arc::new(other_key()), Arc::new(test_key())];
        assert_eq!(unwrap_pdu(&env, Direction::Request, &CH, &keys, &c).unwrap().1, MODBUS_PDU);
    }

    #[test]
    fn truncated_or_padded_envelope_rejected() {
        let key = test_key();
        let c = SequenceCounter::new();
        let env = wrap_pdu(MODBUS_PDU, aad(Direction::Request, ProtocolId::ModbusTcp, 1, 1), &key).unwrap();
        assert!(matches!(open(&env[..env.len() - 1], Direction::Request, test_key, &c), Err(FrameError::MalformedEnvelope(_))));
        let mut longer = env.clone();
        longer.push(0);
        assert!(matches!(open(&longer, Direction::Request, test_key, &c), Err(FrameError::MalformedEnvelope(_))));
    }

    #[test]
    fn session_store_rekey_candidates() {
        let s = SessionKeyStore::new();
        assert!(!s.is_ready());
        s.insert(WILDCARD_DEVICE_ID, test_key());
        s.set_pending(other_key());
        // Sealing still uses the current key; receiving accepts both.
        assert_eq!(s.load(9).unwrap().sk(), &[0x11; SK_SIZE]);
        let r = s.recv_keys(9);
        assert_eq!(r.len(), 2);
        assert_eq!(r[1].sk(), &[0x22; SK_SIZE]);
        // Promotion: new key seals; old key is kept as previous.
        assert!(s.promote_pending());
        assert_eq!(s.load(9).unwrap().sk(), &[0x22; SK_SIZE]);
        let r = s.recv_keys(9);
        assert_eq!(r.len(), 2);
        assert_eq!(r[1].sk(), &[0x11; SK_SIZE]);
    }

    #[test]
    fn session_store_per_device_overrides_wildcard() {
        let s = SessionKeyStore::new();
        s.insert(WILDCARD_DEVICE_ID, test_key());
        s.insert(7, other_key());
        assert_eq!(s.load(7).unwrap().sk(), &[0x22; SK_SIZE]);
        assert_eq!(s.load(1).unwrap().sk(), &[0x11; SK_SIZE]);
    }

    #[test]
    fn file_key_store_roundtrip() {
        let dir  = std::env::temp_dir();
        let path = dir.join("test_keys_v8_fmt2.json");
        let json = format!(
            r#"{{"1":{{"primes":[1000003,1000033,1000037,1000039,1000081,1000099,1000117,1000121,1000133,1000151],"sk_hex":"{}"}}}}"#,
            "ab".repeat(SK_SIZE)
        );
        std::fs::write(&path, json).unwrap();
        let ks  = FileKeyStore::load_from_file(path.to_str().unwrap()).unwrap();
        let key = ks.load(1).unwrap();
        assert_eq!(key.primes()[0], 1_000_003);
        assert_eq!(key.sk(), &[0xab; SK_SIZE]);
        assert_eq!(ks.recv_keys(1).len(), 1);
        std::fs::write(&path, r#"{"1":{"primes":[4],"sk_hex":"00"}}"#).unwrap();
        assert!(FileKeyStore::load_from_file(path.to_str().unwrap()).is_err());
        let _ = std::fs::remove_file(&path);
    }

    // CVF-V5-7: every byte value survives the latin1 mapping, and the frame
    // is a v8 ciphertext (it opens with decrypt_bytes_v8_key directly).
    #[test]
    fn all_byte_values_roundtrip_through_v8() {
        let key = test_key();
        let c = SequenceCounter::new();
        let pdu: Vec<u8> = (0u8..=255).collect();
        let a = aad(Direction::Request, ProtocolId::ModbusTcp, 9, 1);
        let env = wrap_pdu(&pdu, a, &key).unwrap();
        assert!(decrypt_bytes_v8_key(&env[ENVELOPE_HEADER_SIZE..], &key, &a.to_bytes()).is_ok());
        assert_eq!(open(&env, Direction::Request, test_key, &c).unwrap(), pdu);
    }
}
