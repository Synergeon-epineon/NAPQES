//! Authenticated post-quantum key establishment for the LegacyShield gateway.
//!
//! One TCP exchange on the management port gives both gateways the same NAPQES
//! v8 session key. The key is derived from three independent secrets:
//!
//! - a **FrodoKEM** shared secret (IND-CCA2, unstructured LWE, post-quantum).
//!   The parameter set is a [`KemSuite`]; the default is
//!   **FrodoKEM-1344-SHAKE** (NIST level 5). Only SHAKE variants exist, so no
//!   AES is used;
//! - an **ephemeral X25519** shared secret (classical; both sides use fresh
//!   keys for every exchange);
//! - the **commissioning pre-shared key (PSK)** installed on both gateways.
//!
//! Both sides confirm the key before it is used.
//!
//! # Protocol (format "LSK2")
//!
//! ```text
//! Responder (server-side GW)                    Initiator (client-side GW)
//!   suite S = policy.offer
//!   fresh FrodoKEM keypair (pk, sk) for S
//!   fresh X25519 keypair (x_R, X_R)
//!   ── "LSK2" || id(S) || X_R || pk ─────────────►
//!                                                 refuse S unless in policy.accept
//!                                                 (ct, ss_pq) = Encaps_S(pk)
//!                                                 fresh X25519 keypair (x_I, X_I)
//!                                                 ss_ec = X25519(x_I, X_R)
//!                                                 derive prk, K_conf, key
//!                                                 install key as *pending*
//!   ◄──────────────────────── X_I || ct || tag_I ──
//!   ss_pq = Decaps_S(ct, sk); ss_ec = X25519(x_R, X_I)
//!   derive prk, K_conf
//!   verify tag_I  (else KEM_AUTH_FAIL, abort)
//!   install key as *current*
//!   ── tag_R ─────────────────────────────────────►
//!                                                 verify tag_R (else abort)
//!                                                 promote pending → current
//!
//! lp(x)  = u32be(|x|) || x
//! th     = SHA-256("LSK2" || id(S) || lp(X_R) || lp(pk) || lp(X_I) || lp(ct))
//! prk    = HMAC-SHA256(key = PSK, "LSK2 key" || lp(ss_pq) || ss_ec || th)
//! key    = kem::derive_v8_key(prk)        (HKDF-SHA256 → primes + sk)
//! K_conf = HMAC-SHA256(key = prk, "LSK2 confirm")
//! tag_I  = HMAC-SHA256(K_conf, "initiator"),  tag_R = HMAC-SHA256(K_conf, "responder")
//! ```
//!
//! Message sizes (bytes):
//!
//! | Suite | Hello (responder) | Reply (initiator) |
//! |---|---|---|
//! | FrodoKEM-640-SHAKE | 9,653 | 9,784 |
//! | FrodoKEM-976-SHAKE | 15,669 | 15,808 |
//! | FrodoKEM-1344-SHAKE | 21,557 | 21,696 |
//!
//! # Security properties
//!
//! - **Confidentiality against a passive attacker,** including one with a
//!   quantum computer: the session key stays secret as long as **any one** of
//!   these holds: FrodoKEM is unbroken, X25519 is unbroken (classical
//!   attacker only), or the PSK is secret. `prk` is HMAC keyed by the PSK over
//!   both shared secrets: a PRF if the PSK is secret, and an extractor of the
//!   same kind as HKDF-Extract if it is not.
//! - **Active man-in-the-middle:** an attacker who substitutes `pk`, `X_R`,
//!   `X_I` or `ct` learns its own halves but cannot compute `prk` without the
//!   PSK, so it cannot produce a valid `tag_I` or `tag_R`. The exchange fails
//!   closed and the responder raises a `KEM_AUTH_FAIL` SIEM event. An attacker
//!   holding the PSK *and* sitting actively on the management path can
//!   impersonate a gateway, so the PSK must be protected like any long-term
//!   credential.
//! - **Small-order X25519 points** are refused (RFC 7748 §6.1): otherwise a
//!   peer could make the classical secret a known constant.
//! - **Not provided:** public-key (certificate) authentication. Signature-based
//!   authentication is on the roadmap.
//!
//! # Suite selection and downgrade
//!
//! There is no negotiation. The responder offers the single suite it is
//! configured with ([`LskPolicy::offer`]). The initiator refuses, before
//! encapsulating, any suite that is not in [`LskPolicy::accept`], and raises
//! a `KEM_SUITE_REJECTED` SIEM event. The suite identifier is part of `th`, so
//! rewriting it in transit changes `prk` and the confirmation tags fail.
//!
//! # Periodic re-keying
//!
//! `run_initiator_loop` repeats the exchange every `interval_secs`. The
//! `SessionKeyStore` pending / previous mechanism keeps traffic flowing across
//! the switch (see `ot_frame::SessionKeyStore`).

use std::sync::Arc;
use std::time::Duration;

use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey, SharedSecret};

use crate::kem::{derive_v8_key, KemSuite, X25519_KEY_SIZE};
use crate::NapqesKey;
use crate::ot_frame::{SessionKeyStore, WILDCARD_DEVICE_ID};

type HmacSha256 = Hmac<Sha256>;

const MAGIC: &[u8; 4] = b"LSK2";
/// Magic, suite identifier and the responder's X25519 public key.
const HELLO_HEADER_SIZE: usize = MAGIC.len() + 1 + X25519_KEY_SIZE;
const TAG_SIZE: usize = 32;
/// Largest frame accepted. The largest message, the FrodoKEM-1344 reply, is
/// 21,696 bytes.
const MAX_FRAME: usize = 64 * 1024;
/// Minimum PSK length accepted from configuration.
pub const MIN_PSK_LEN: usize = 32;
/// Default suite: FrodoKEM-1344-SHAKE, NIST level 5. Exchanges are
/// periodic (hourly by default), so the larger messages cost little.
pub const DEFAULT_SUITE: KemSuite = KemSuite::Frodo1344Shake;
/// Default upper bound on one complete exchange.
pub const DEFAULT_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(15);

// ─── Policy ──────────────────────────────────────────────────────────────────

/// Which suite an exchange uses, and how long it may take.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LskPolicy {
    /// Suite the responder offers.
    pub offer: KemSuite,
    /// Suites the initiator accepts. Any other suite is refused before
    /// encapsulation.
    pub accept: Vec<KemSuite>,
    /// Upper bound on one complete exchange. A stalled peer cannot hold either
    /// side for longer than this.
    pub timeout: Duration,
}

impl Default for LskPolicy {
    fn default() -> Self {
        Self { offer: DEFAULT_SUITE, accept: vec![DEFAULT_SUITE], timeout: DEFAULT_EXCHANGE_TIMEOUT }
    }
}

impl LskPolicy {
    /// A policy that offers and accepts `suite` only.
    pub fn only(suite: KemSuite) -> Self {
        Self { offer: suite, accept: vec![suite], ..Self::default() }
    }

    pub fn accepts(&self, suite: KemSuite) -> bool {
        self.accept.contains(&suite)
    }

    fn accepted_names(&self) -> String {
        self.accept.iter().map(|s| s.name()).collect::<Vec<_>>().join(", ")
    }
}

// ─── PSK ─────────────────────────────────────────────────────────────────────

/// Volatile wipe, so the compiler cannot elide it (same as `crate::zeroize_sk`,
/// for any length).
fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
}

/// Secret bytes (FrodoKEM secret key, shared secret), wiped on drop.
struct Secret(Vec<u8>);

impl Drop for Secret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// Commissioning pre-shared key. Wiped from memory on drop.
pub struct Psk(Vec<u8>);

impl Psk {
    pub fn new(bytes: Vec<u8>) -> Result<Self, String> {
        if bytes.len() < MIN_PSK_LEN {
            return Err(format!("KEM PSK must be at least {} bytes, got {}", MIN_PSK_LEN, bytes.len()));
        }
        Ok(Self(bytes))
    }

    /// Parse a hex string (whitespace ignored).
    pub fn from_hex(hex: &str) -> Result<Self, String> {
        let clean: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
        if !clean.len().is_multiple_of(2) || !clean.is_ascii() {
            return Err("KEM PSK hex must have an even number of hex digits".into());
        }
        let bytes = (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16))
            .collect::<Result<Vec<u8>, _>>()
            .map_err(|_| "KEM PSK is not valid hex".to_string())?;
        Self::new(bytes)
    }
}

impl Drop for Psk {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

// ─── Errors and events ───────────────────────────────────────────────────────

/// Why an exchange failed.
#[derive(Debug)]
pub enum KemError {
    /// Key confirmation failed: wrong PSK, or a man-in-the-middle.
    Auth(String),
    /// The peer offered a suite this side does not accept.
    Policy(String),
    /// Network, framing, timeout or KEM-input error.
    Protocol(String),
}

impl std::fmt::Display for KemError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KemError::Auth(s) => write!(f, "KEM authentication failed: {}", s),
            KemError::Policy(s) => write!(f, "KEM suite refused: {}", s),
            KemError::Protocol(s) => write!(f, "KEM exchange error: {}", s),
        }
    }
}

/// Callback for security events (`event_id`, detail), e.g. a SIEM exporter.
pub type KemEventSink = Arc<dyn Fn(&'static str, String) + Send + Sync>;

fn proto<E: std::fmt::Display>(ctx: &'static str) -> impl FnOnce(E) -> KemError {
    move |e| KemError::Protocol(format!("{}: {}", ctx, e))
}

/// Forward security-relevant failures to the event sink.
fn report(e: &KemError, events: &Option<KemEventSink>) {
    match (e, events) {
        (KemError::Auth(d), Some(ev)) => ev("KEM_AUTH_FAIL", d.clone()),
        (KemError::Policy(d), Some(ev)) => ev("KEM_SUITE_REJECTED", d.clone()),
        _ => {}
    }
}

// ─── Key schedule ────────────────────────────────────────────────────────────

/// The public values of one exchange, in wire order.
struct Transcript<'a> {
    suite: KemSuite,
    x_r:   &'a [u8],
    pk:    &'a [u8],
    x_i:   &'a [u8],
    ct:    &'a [u8],
}

impl Transcript<'_> {
    fn hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(MAGIC);
        h.update([self.suite.id()]);
        for part in [self.x_r, self.pk, self.x_i, self.ct] {
            h.update((part.len() as u32).to_be_bytes());
            h.update(part);
        }
        h.finalize().into()
    }
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// X25519 with the peer's public key, refusing small-order points.
fn x25519(secret: EphemeralSecret, peer: &[u8]) -> Result<SharedSecret, KemError> {
    let peer: [u8; X25519_KEY_SIZE] = peer
        .try_into()
        .map_err(|_| KemError::Protocol("X25519 public key has the wrong length".into()))?;
    let shared = secret.diffie_hellman(&X25519PublicKey::from(peer));
    if !shared.was_contributory() {
        return Err(KemError::Protocol(
            "peer sent a small-order X25519 point; the classical secret would be a known constant".into(),
        ));
    }
    Ok(shared)
}

/// Output of the key schedule: PSK-bound secret and confirmation key.
struct Schedule {
    prk:    [u8; 32],
    k_conf: [u8; 32],
}

impl Schedule {
    fn new(psk: &Psk, t: &Transcript<'_>, ss_pq: &[u8], ss_ec: &[u8]) -> Self {
        let th = t.hash();
        let ss_pq_len = (ss_pq.len() as u32).to_be_bytes();
        let prk = hmac(&psk.0, &[b"LSK2 key", &ss_pq_len, ss_pq, ss_ec, &th]);
        let k_conf = hmac(&prk, &[b"LSK2 confirm"]);
        Self { prk, k_conf }
    }
    fn session_key(&self) -> Result<NapqesKey, KemError> {
        derive_v8_key(&self.prk).map_err(|e| KemError::Protocol(format!("key derivation: {}", e)))
    }
    fn tag(&self, role: &[u8]) -> [u8; TAG_SIZE] {
        hmac(&self.k_conf, &[role])
    }
    fn verify(&self, role: &[u8], tag: &[u8]) -> bool {
        let mut m = HmacSha256::new_from_slice(&self.k_conf).expect("HMAC accepts any key length");
        m.update(role);
        m.verify_slice(tag).is_ok() // constant-time comparison
    }
}

impl Drop for Schedule {
    fn drop(&mut self) {
        crate::zeroize_sk(&mut self.prk);
        crate::zeroize_sk(&mut self.k_conf);
    }
}

// ─── Framing ─────────────────────────────────────────────────────────────────

async fn recv_framed(stream: &mut TcpStream) -> Result<Vec<u8>, KemError> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await.map_err(proto("recv length"))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME {
        return Err(KemError::Protocol(format!("frame too large: {} bytes", len)));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await.map_err(proto("recv payload"))?;
    Ok(buf)
}

async fn send_framed(stream: &mut TcpStream, data: &[u8]) -> Result<(), KemError> {
    let mut out = Vec::with_capacity(4 + data.len());
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
    stream.write_all(&out).await.map_err(proto("send"))
}

// ─── Responder (server-side gateway) ─────────────────────────────────────────

async fn responder_exchange(
    mut stream: TcpStream,
    psk:        &Psk,
    store:      &SessionKeyStore,
    policy:     &LskPolicy,
) -> Result<KemSuite, KemError> {
    let _ = stream.set_nodelay(true);
    let suite = policy.offer;
    let (pk, sk) = suite.keypair();
    let sk = Secret(sk);
    let x_r = EphemeralSecret::random_from_rng(OsRng);
    let x_r_pub = X25519PublicKey::from(&x_r);

    let mut hello = Vec::with_capacity(HELLO_HEADER_SIZE + pk.len());
    hello.extend_from_slice(MAGIC);
    hello.push(suite.id());
    hello.extend_from_slice(x_r_pub.as_bytes());
    hello.extend_from_slice(&pk);
    send_framed(&mut stream, &hello).await?;

    let msg = recv_framed(&mut stream).await?;
    let expected = X25519_KEY_SIZE + suite.ciphertext_size() + TAG_SIZE;
    if msg.len() != expected {
        return Err(KemError::Protocol(format!(
            "unexpected reply size {} (expected {} for {})", msg.len(), expected, suite
        )));
    }
    let (x_i_pub, rest) = msg.split_at(X25519_KEY_SIZE);
    let (ct, tag_i) = rest.split_at(suite.ciphertext_size());
    let ss_pq = Secret(suite.decapsulate(ct, &sk.0).map_err(KemError::Protocol)?);
    let ss_ec = x25519(x_r, x_i_pub)?;
    let t = Transcript { suite, x_r: x_r_pub.as_bytes(), pk: &pk, x_i: x_i_pub, ct };
    let sched = Schedule::new(psk, &t, &ss_pq.0, ss_ec.as_bytes());
    if !sched.verify(b"initiator", tag_i) {
        return Err(KemError::Auth("initiator key confirmation did not verify".into()));
    }
    store.insert(WILDCARD_DEVICE_ID, sched.session_key()?);
    send_framed(&mut stream, &sched.tag(b"responder")).await?;
    Ok(suite)
}

/// Accept **one** exchange on `listener` and, if it authenticates, install
/// the new session key in `store`. Returns the suite used.
pub async fn run_responder_once(
    listener: &TcpListener,
    psk:      &Psk,
    store:    &SessionKeyStore,
    policy:   &LskPolicy,
) -> Result<KemSuite, KemError> {
    let (stream, peer) = listener.accept().await.map_err(proto("accept"))?;
    eprintln!("[kem-responder] exchange from {}", peer);
    timeout(policy.timeout, responder_exchange(stream, psk, store, policy))
        .await
        .map_err(|_| KemError::Protocol(format!("exchange with {} timed out", peer)))?
}

/// Re-key loop for the server-side gateway. Runs indefinitely.
pub async fn run_responder_loop(
    listener: TcpListener,
    psk:      Arc<Psk>,
    store:    Arc<SessionKeyStore>,
    policy:   LskPolicy,
    events:   Option<KemEventSink>,
) {
    loop {
        match run_responder_once(&listener, &psk, &store, &policy).await {
            Ok(suite) => eprintln!(
                "[kem-responder] authenticated session key installed ({} + X25519 + PSK)", suite
            ),
            Err(e) => {
                eprintln!("[kem-responder] {}", e);
                report(&e, &events);
                sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

// ─── Initiator (client-side gateway) ─────────────────────────────────────────

async fn initiator_exchange(
    peer_addr: &str,
    psk:       &Psk,
    store:     &SessionKeyStore,
    policy:    &LskPolicy,
) -> Result<KemSuite, KemError> {
    let mut stream = TcpStream::connect(peer_addr).await.map_err(proto("connect"))?;
    let _ = stream.set_nodelay(true);
    let hello = recv_framed(&mut stream).await?;
    if hello.len() < HELLO_HEADER_SIZE || &hello[..MAGIC.len()] != MAGIC {
        return Err(KemError::Protocol("peer does not speak LSK2".into()));
    }
    let id = hello[MAGIC.len()];
    let suite = KemSuite::from_id(id).ok_or_else(|| {
        KemError::Policy(format!("peer offered unknown suite 0x{:02x}; accepted: {}", id, policy.accepted_names()))
    })?;
    if !policy.accepts(suite) {
        return Err(KemError::Policy(format!(
            "peer offered {} (NIST level {}); accepted: {}",
            suite, suite.nist_level(), policy.accepted_names()
        )));
    }
    let x_r_pub = &hello[MAGIC.len() + 1..HELLO_HEADER_SIZE];
    let pk = &hello[HELLO_HEADER_SIZE..];
    if pk.len() != suite.public_key_size() {
        return Err(KemError::Protocol(format!(
            "unexpected {} public key size {}", suite, pk.len()
        )));
    }
    let (ct, ss_pq) = suite.encapsulate(pk).map_err(KemError::Protocol)?;
    let ss_pq = Secret(ss_pq);
    let x_i = EphemeralSecret::random_from_rng(OsRng);
    let x_i_pub = X25519PublicKey::from(&x_i);
    let ss_ec = x25519(x_i, x_r_pub)?;
    let t = Transcript { suite, x_r: x_r_pub, pk, x_i: x_i_pub.as_bytes(), ct: &ct };
    let sched = Schedule::new(psk, &t, &ss_pq.0, ss_ec.as_bytes());
    // Pending first: the responder starts sealing with the new key as soon as
    // it has verified tag_I, possibly before tag_R reaches us.
    store.set_pending(sched.session_key()?);

    let mut msg = Vec::with_capacity(X25519_KEY_SIZE + ct.len() + TAG_SIZE);
    msg.extend_from_slice(x_i_pub.as_bytes());
    msg.extend_from_slice(&ct);
    msg.extend_from_slice(&sched.tag(b"initiator"));
    send_framed(&mut stream, &msg).await?;

    let tag_r = recv_framed(&mut stream).await?;
    if !sched.verify(b"responder", &tag_r) {
        return Err(KemError::Auth("responder key confirmation did not verify".into()));
    }
    store.promote_pending();
    Ok(suite)
}

/// Run **one** exchange as initiator against `peer_addr`. On success the new
/// key is current in `store` and the suite used is returned; on failure any
/// pending key is discarded.
pub async fn run_initiator_once(
    peer_addr: &str,
    psk:       &Psk,
    store:     &SessionKeyStore,
    policy:    &LskPolicy,
) -> Result<KemSuite, KemError> {
    let r = match timeout(policy.timeout, initiator_exchange(peer_addr, psk, store, policy)).await {
        Ok(r) => r,
        Err(_) => Err(KemError::Protocol(format!("exchange with {} timed out", peer_addr))),
    };
    if r.is_err() {
        store.clear_pending();
    }
    r
}

/// Re-key loop for the client-side gateway: one exchange at start-up, then one
/// every `interval_secs` (0 = start-up only). Runs indefinitely.
pub async fn run_initiator_loop(
    peer_addr:     String,
    interval_secs: u64,
    psk:           Arc<Psk>,
    store:         Arc<SessionKeyStore>,
    policy:        LskPolicy,
    events:        Option<KemEventSink>,
) {
    loop {
        match run_initiator_once(&peer_addr, &psk, &store, &policy).await {
            Ok(suite) => {
                eprintln!("[kem-initiator] authenticated session key installed ({} + X25519 + PSK)", suite);
                if interval_secs == 0 {
                    return;
                }
                sleep(Duration::from_secs(interval_secs)).await;
            }
            Err(e) => {
                eprintln!("[kem-initiator] {}; retrying in 5s", e);
                report(&e, &events);
                sleep(Duration::from_secs(5)).await;
            }
        }
    }
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ot_frame::KeyStore;

    fn psk(b: u8) -> Psk {
        Psk::new(vec![b; 32]).unwrap()
    }

    struct Outcome {
        responder: Result<KemSuite, KemError>,
        initiator: Result<KemSuite, KemError>,
        store_r:   SessionKeyStore,
        store_i:   SessionKeyStore,
    }

    async fn exchange(psk_r: Psk, psk_i: Psk, policy_r: LskPolicy, policy_i: LskPolicy) -> Outcome {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let resp = tokio::spawn(async move {
            let s = SessionKeyStore::new();
            let r = run_responder_once(&listener, &psk_r, &s, &policy_r).await;
            (r, s)
        });
        let store_i = SessionKeyStore::new();
        let initiator = run_initiator_once(&addr, &psk_i, &store_i, &policy_i).await;
        let (responder, store_r) = resp.await.unwrap();
        Outcome { responder, initiator, store_r, store_i }
    }

    /// Serve one hand-crafted hello to the first connection on a fresh
    /// listener, then read (and drop) whatever the initiator sends back.
    async fn fake_responder(hello: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            send_framed(&mut s, &hello).await.unwrap();
            let _ = recv_framed(&mut s).await;
            let _ = send_framed(&mut s, &[0u8; TAG_SIZE]).await;
        });
        addr
    }

    fn hello(suite_id: u8, x_r: &[u8; 32], pk: &[u8]) -> Vec<u8> {
        let mut h = MAGIC.to_vec();
        h.push(suite_id);
        h.extend_from_slice(x_r);
        h.extend_from_slice(pk);
        h
    }

    #[test]
    fn default_policy_is_frodokem_1344_only() {
        let p = LskPolicy::default();
        assert_eq!(p.offer, KemSuite::Frodo1344Shake);
        assert_eq!(p.accept, vec![KemSuite::Frodo1344Shake]);
        assert_eq!(p.timeout, DEFAULT_EXCHANGE_TIMEOUT);
    }

    #[tokio::test]
    async fn every_suite_derives_the_same_confirmed_key() {
        for suite in KemSuite::ALL {
            let o = exchange(psk(7), psk(7), LskPolicy::only(suite), LskPolicy::only(suite)).await;
            assert_eq!(o.responder.unwrap(), suite);
            assert_eq!(o.initiator.unwrap(), suite);
            let kr = o.store_r.load(1).unwrap();
            let ki = o.store_i.load(1).unwrap();
            assert_eq!(kr.primes(), ki.primes(), "{}", suite);
            assert_eq!(kr.sk(), ki.sk(), "{}", suite);
            assert_eq!(o.store_i.recv_keys(1).len(), 1, "no pending key left after promotion");
            let mut seen = std::collections::HashSet::new();
            for &p in ki.primes() {
                assert!(crate::is_prime(p));
                assert!(seen.insert(p));
            }
        }
    }

    #[tokio::test]
    async fn default_policy_exchange_uses_1344() {
        let o = exchange(psk(7), psk(7), LskPolicy::default(), LskPolicy::default()).await;
        assert_eq!(o.initiator.unwrap(), KemSuite::Frodo1344Shake);
        assert_eq!(o.responder.unwrap(), KemSuite::Frodo1344Shake);
    }

    #[tokio::test]
    async fn wrong_psk_fails_closed_on_both_sides() {
        let o = exchange(psk(7), psk(8), LskPolicy::default(), LskPolicy::default()).await;
        assert!(matches!(o.responder, Err(KemError::Auth(_))), "responder must reject tag_I");
        assert!(o.initiator.is_err(), "initiator must not complete");
        assert!(!o.store_r.is_ready(), "responder must not install a key");
        assert!(!o.store_i.is_ready(), "initiator must not install a key");
        assert!(o.store_i.recv_keys(1).is_empty(), "pending key must be discarded");
    }

    /// A responder (or an attacker) offering a suite below the initiator's
    /// policy is refused before any key material is derived.
    #[tokio::test]
    async fn suite_outside_policy_is_refused() {
        let o = exchange(
            psk(7), psk(7),
            LskPolicy::only(KemSuite::Frodo640Shake),
            LskPolicy::default(),
        ).await;
        match &o.initiator {
            Err(KemError::Policy(d)) => assert!(d.contains("FrodoKEM-640-SHAKE"), "{}", d),
            other => panic!("expected a policy refusal, got {:?}", other),
        }
        assert!(o.responder.is_err(), "responder must not complete");
        assert!(!o.store_r.is_ready());
        assert!(!o.store_i.is_ready());
        assert!(o.store_i.recv_keys(1).is_empty());
    }

    #[tokio::test]
    async fn accept_list_with_several_suites_takes_the_offer() {
        let accept = LskPolicy {
            accept: vec![KemSuite::Frodo976Shake, KemSuite::Frodo1344Shake],
            ..LskPolicy::default()
        };
        let o = exchange(psk(7), psk(7), LskPolicy::only(KemSuite::Frodo976Shake), accept).await;
        assert_eq!(o.initiator.unwrap(), KemSuite::Frodo976Shake);
        assert_eq!(o.responder.unwrap(), KemSuite::Frodo976Shake);
    }

    #[tokio::test]
    async fn unknown_suite_identifier_is_refused() {
        let (pk, _) = KemSuite::Frodo1344Shake.keypair();
        let addr = fake_responder(hello(0x7f, &[9u8; 32], &pk)).await;
        let si = SessionKeyStore::new();
        let r = run_initiator_once(&addr, &psk(7), &si, &LskPolicy::default()).await;
        assert!(matches!(r, Err(KemError::Policy(_))), "got {:?}", r);
        assert!(!si.is_ready());
    }

    /// A public key whose size does not match the announced suite is refused.
    #[tokio::test]
    async fn public_key_size_must_match_the_suite() {
        let (pk640, _) = KemSuite::Frodo640Shake.keypair();
        let addr = fake_responder(hello(KemSuite::Frodo1344Shake.id(), &[9u8; 32], &pk640)).await;
        let si = SessionKeyStore::new();
        let r = run_initiator_once(&addr, &psk(7), &si, &LskPolicy::default()).await;
        assert!(matches!(r, Err(KemError::Protocol(_))), "got {:?}", r);
        assert!(!si.is_ready());
    }

    /// An all-zero X25519 key is a small-order point: refused.
    #[tokio::test]
    async fn small_order_x25519_point_is_refused() {
        let (pk, _) = KemSuite::Frodo1344Shake.keypair();
        let addr = fake_responder(hello(KemSuite::Frodo1344Shake.id(), &[0u8; 32], &pk)).await;
        let si = SessionKeyStore::new();
        let r = run_initiator_once(&addr, &psk(7), &si, &LskPolicy::default()).await;
        match &r {
            Err(KemError::Protocol(d)) => assert!(d.contains("small-order"), "{}", d),
            other => panic!("expected a small-order refusal, got {:?}", other),
        }
        assert!(!si.is_ready());
        assert!(si.recv_keys(1).is_empty());
    }

    /// An active attacker replaces the responder's FrodoKEM and X25519 keys
    /// with its own. It learns both shared secrets but, lacking the PSK,
    /// cannot complete the exchange.
    #[tokio::test]
    async fn substituted_public_keys_are_detected() {
        let (pk, _sk) = KemSuite::Frodo1344Shake.keypair();
        let x = EphemeralSecret::random_from_rng(OsRng);
        let x_pub = *X25519PublicKey::from(&x).as_bytes();
        let addr = fake_responder(hello(KemSuite::Frodo1344Shake.id(), &x_pub, &pk)).await;
        let si = SessionKeyStore::new();
        let r = run_initiator_once(&addr, &psk(7), &si, &LskPolicy::default()).await;
        assert!(matches!(r, Err(KemError::Auth(_))), "got {:?}", r);
        assert!(!si.is_ready());
    }

    /// Every public value, including the suite identifier, is bound into the
    /// transcript hash, hence into `prk` and both confirmation tags.
    #[test]
    fn transcript_binds_the_suite_and_every_public_value() {
        let base = Transcript {
            suite: KemSuite::Frodo1344Shake, x_r: b"XR", pk: b"PK", x_i: b"XI", ct: b"CT",
        };
        let h = base.hash();
        let variants = [
            Transcript { suite: KemSuite::Frodo976Shake, ..base },
            Transcript { x_r: b"XR'", ..base },
            Transcript { pk: b"PK'", ..base },
            Transcript { x_i: b"XI'", ..base },
            Transcript { ct: b"CT'", ..base },
            // Moving a byte across a field boundary must also change the hash.
            Transcript { x_r: b"XRP", pk: b"K", ..base },
        ];
        for v in &variants {
            assert_ne!(v.hash(), h);
        }
        let p = psk(7);
        let a = Schedule::new(&p, &base, &[1u8; 32], &[2u8; 32]);
        let b = Schedule::new(&p, &variants[0], &[1u8; 32], &[2u8; 32]);
        assert_ne!(a.tag(b"initiator"), b.tag(b"initiator"));
    }

    /// Changing either shared secret, or the PSK, changes the key.
    #[test]
    fn key_depends_on_every_secret() {
        let t = Transcript {
            suite: KemSuite::Frodo1344Shake, x_r: b"XR", pk: b"PK", x_i: b"XI", ct: b"CT",
        };
        let prk = |p: u8, pq: u8, ec: u8| Schedule::new(&psk(p), &t, &[pq; 32], &[ec; 32]).prk;
        let base = prk(7, 1, 2);
        assert_ne!(prk(8, 1, 2), base);
        assert_ne!(prk(7, 3, 2), base);
        assert_ne!(prk(7, 1, 3), base);
    }

    /// The configured timeout bounds a stalled exchange.
    #[tokio::test]
    async fn stalled_peer_hits_the_configured_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let (_s, _) = listener.accept().await.unwrap();
            sleep(Duration::from_secs(30)).await; // never sends a hello
        });
        let policy = LskPolicy { timeout: Duration::from_millis(300), ..LskPolicy::default() };
        let started = std::time::Instant::now();
        let r = run_initiator_once(&addr, &psk(7), &SessionKeyStore::new(), &policy).await;
        assert!(matches!(&r, Err(KemError::Protocol(d)) if d.contains("timed out")), "got {:?}", r);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn psk_validation() {
        assert!(Psk::new(vec![0; 31]).is_err());
        assert!(Psk::from_hex(&"ab".repeat(32)).is_ok());
        assert!(Psk::from_hex("abc").is_err());
        assert!(Psk::from_hex(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn largest_message_fits_a_frame() {
        let s = KemSuite::Frodo1344Shake;
        assert!(HELLO_HEADER_SIZE + s.public_key_size() <= MAX_FRAME);
        assert!(X25519_KEY_SIZE + s.ciphertext_size() + TAG_SIZE <= MAX_FRAME);
        assert_eq!(HELLO_HEADER_SIZE + s.public_key_size(), 21_557);
        assert_eq!(X25519_KEY_SIZE + s.ciphertext_size() + TAG_SIZE, 21_696);
    }
}
