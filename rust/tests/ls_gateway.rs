//! End-to-end tests for the LegacyShield gateway pair, run in-process over
//! loopback TCP: master → client-side GW ══ tunnel ══ server-side GW → mock PLC.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use napqes::gateway::{self, GatewayConfig};
use napqes::protocols::dnp3;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

const PSK_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const PSK_B: &str = "2222222222222222222222222222222222222222222222222222222222222222";

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

// ─── Mocks ───────────────────────────────────────────────────────────────────

/// Modbus TCP server answering FC 0x03 with register i = start + i.
async fn mock_plc(requests: Arc<AtomicUsize>) -> u16 {
    mock_plc_counting(requests, Arc::new(AtomicUsize::new(0))).await
}

/// As `mock_plc`, also counting accepted TCP connections.
async fn mock_plc_counting(requests: Arc<AtomicUsize>, connections: Arc<AtomicUsize>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            connections.fetch_add(1, Ordering::SeqCst);
            let requests = Arc::clone(&requests);
            tokio::spawn(async move {
                let mut h = [0u8; 7];
                while s.read_exact(&mut h).await.is_ok() {
                    let len = u16::from_be_bytes([h[4], h[5]]) as usize;
                    let mut pdu = vec![0u8; len - 1];
                    s.read_exact(&mut pdu).await.unwrap();
                    requests.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(pdu[0], 0x03);
                    let start = u16::from_be_bytes([pdu[1], pdu[2]]);
                    let n = u16::from_be_bytes([pdu[3], pdu[4]]);
                    let mut resp_pdu = vec![0x03, (2 * n) as u8];
                    for i in 0..n {
                        resp_pdu.extend_from_slice(&(start + i).to_be_bytes());
                    }
                    let mut adu = vec![h[0], h[1], 0, 0];
                    adu.extend_from_slice(&((resp_pdu.len() + 1) as u16).to_be_bytes());
                    adu.push(h[6]);
                    adu.extend_from_slice(&resp_pdu);
                    if s.write_all(&adu).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

/// DNP3 outstation: answers each frame with the same user data, addresses swapped.
async fn mock_outstation() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                loop {
                    let mut f = vec![0u8; 10];
                    if s.read_exact(&mut f).await.is_err() {
                        return;
                    }
                    let total = dnp3::total_frame_len(f[2]).unwrap();
                    f.resize(total, 0);
                    s.read_exact(&mut f[10..]).await.unwrap();
                    let (h, sealed) = dnp3::strip(&f).expect("outstation received a valid frame");
                    let mut reply = vec![0x44];
                    reply.extend_from_slice(&h.source.to_le_bytes());
                    reply.extend_from_slice(&h.destination.to_le_bytes());
                    reply.extend_from_slice(&sealed[dnp3::SEALED_HEADER_SIZE..]);
                    s.write_all(&dnp3::rebuild(&reply).unwrap()).await.unwrap();
                }
            });
        }
    });
    port
}

/// UDP SIEM stub collecting CEF lines.
async fn siem() -> (u16, Arc<Mutex<Vec<String>>>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = sock.local_addr().unwrap().port();
    let log = Arc::new(Mutex::new(Vec::new()));
    let l2 = Arc::clone(&log);
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, _)) = sock.recv_from(&mut buf).await {
            l2.lock().unwrap().push(String::from_utf8_lossy(&buf[..n]).into_owned());
        }
    });
    (port, log)
}

fn has_event(log: &Arc<Mutex<Vec<String>>>, id: &str) -> bool {
    log.lock().unwrap().iter().any(|l| l.contains(&format!("|{}|", id)))
}

/// A man-in-the-middle on the tunnel. `mutate(n, envelope)` sees every
/// client→server envelope (n counts from 0) and returns the envelopes to send.
async fn tunnel_mitm<F>(upstream: u16, mutate: F) -> u16
where
    F: Fn(usize, Vec<u8>) -> Vec<Vec<u8>> + Send + Sync + 'static,
{
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let mutate = Arc::new(mutate);
    tokio::spawn(async move {
        loop {
            let (c, _) = l.accept().await.unwrap();
            let s = TcpStream::connect(("127.0.0.1", upstream)).await.unwrap();
            let (mut cr, mut cw) = c.into_split();
            let (mut sr, mut sw) = s.into_split();
            tokio::spawn(async move { let _ = tokio::io::copy(&mut sr, &mut cw).await; });
            let mutate = Arc::clone(&mutate);
            tokio::spawn(async move {
                // Hello, then (after the server's reply) the key-possession proof.
                for len in [21usize, 32] {
                    let mut buf = vec![0u8; len];
                    cr.read_exact(&mut buf).await.unwrap();
                    sw.write_all(&buf).await.unwrap();
                }
                let mut n = 0;
                loop {
                    let mut env = vec![0u8; 24];
                    if cr.read_exact(&mut env).await.is_err() {
                        return;
                    }
                    let blob = u32::from_be_bytes(env[20..24].try_into().unwrap()) as usize;
                    env.resize(24 + blob, 0);
                    cr.read_exact(&mut env[24..]).await.unwrap();
                    for out in mutate(n, env) {
                        if sw.write_all(&out).await.is_err() {
                            return;
                        }
                    }
                    n += 1;
                }
            });
        }
    });
    port
}

// ─── Gateway pair ────────────────────────────────────────────────────────────

struct Pair {
    master_port: u16,
    tunnel_port: u16,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Pair {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

type MitmFactory = Box<dyn FnOnce(u16) -> std::pin::Pin<Box<dyn std::future::Future<Output = u16> + Send>>>;

struct Opts {
    protocol: &'static str,
    target: u16,
    siem: u16,
    psk_server: &'static str,
    psk_client: &'static str,
    rekey_secs: u64,
    /// If set, the server side offers this KEM suite instead of the default.
    server_suite: Option<&'static str>,
    /// If set, the client side reaches the tunnel through this port (a MITM).
    mitm: Option<MitmFactory>,
}

async fn start_pair(o: Opts) -> Pair {
    let (tunnel, kem, master) = (free_port(), free_port(), free_port());
    let (p_listen, p_peer, p_target) = match o.protocol {
        "modbus" => ("modbus", "modbus", "modbus"),
        _ => ("dnp3", "dnp3", "dnp3"),
    };
    let server: GatewayConfig = serde_json::from_value(serde_json::json!({
        "role": "server",
        "protocols": [o.protocol],
        format!("{}_tunnel_listen", p_listen): format!("127.0.0.1:{}", tunnel),
        format!("{}_target", p_target): format!("127.0.0.1:{}", o.target),
        "kem_listen_addr": format!("127.0.0.1:{}", kem),
        "kem_psk_hex": o.psk_server,
        "kem_suite": o.server_suite.unwrap_or("FrodoKEM-1344-SHAKE"),
        "siem_addr": format!("127.0.0.1:{}", o.siem),
    })).unwrap();
    let tunnel_seen_by_client = match o.mitm {
        Some(f) => f(tunnel).await,
        None => tunnel,
    };
    let client: GatewayConfig = serde_json::from_value(serde_json::json!({
        "role": "client",
        "protocols": [o.protocol],
        format!("{}_listen", p_listen): format!("127.0.0.1:{}", master),
        format!("{}_tunnel_peer", p_peer): format!("127.0.0.1:{}", tunnel_seen_by_client),
        "kem_peer_addr": format!("127.0.0.1:{}", kem),
        "kem_psk_hex": o.psk_client,
        "kem_rekey_interval_secs": o.rekey_secs,
        "siem_addr": format!("127.0.0.1:{}", o.siem),
    })).unwrap();
    let ts = tokio::spawn(async move { let _ = gateway::run(server).await; });
    sleep(Duration::from_millis(100)).await;
    let tc = tokio::spawn(async move { let _ = gateway::run(client).await; });
    Pair { master_port: master, tunnel_port: tunnel, tasks: vec![ts, tc] }
}

async fn connect_master(port: u16) -> TcpStream {
    for _ in 0..100 {
        if let Ok(s) = TcpStream::connect(("127.0.0.1", port)).await {
            s.set_nodelay(true).unwrap();
            return s;
        }
        sleep(Duration::from_millis(50)).await;
    }
    panic!("client-side gateway never started listening");
}

fn read_req(tid: u16, unit: u8, start: u16, n: u16) -> Vec<u8> {
    let mut a = tid.to_be_bytes().to_vec();
    a.extend_from_slice(&[0, 0, 0, 6, unit, 0x03]);
    a.extend_from_slice(&start.to_be_bytes());
    a.extend_from_slice(&n.to_be_bytes());
    a
}

async fn read_resp(s: &mut TcpStream) -> Vec<u8> {
    let mut h = [0u8; 7];
    timeout(Duration::from_secs(5), s.read_exact(&mut h)).await.expect("response timed out").unwrap();
    let len = u16::from_be_bytes([h[4], h[5]]) as usize;
    let mut rest = vec![0u8; len - 1];
    s.read_exact(&mut rest).await.unwrap();
    let mut out = h.to_vec();
    out.extend_from_slice(&rest);
    out
}

fn check_resp(resp: &[u8], tid: u16, unit: u8, start: u16, n: u16) {
    assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), tid, "transaction id must be preserved");
    assert_eq!(resp[6], unit);
    assert_eq!(resp[7], 0x03);
    assert_eq!(resp[8] as u16, 2 * n);
    for i in 0..n as usize {
        assert_eq!(u16::from_be_bytes([resp[9 + 2 * i], resp[10 + 2 * i]]), start + i as u16);
    }
}

fn opts(protocol: &'static str, target: u16, siem: u16) -> Opts {
    Opts { protocol, target, siem, psk_server: PSK_A, psk_client: PSK_A, rekey_secs: 0, server_suite: None, mitm: None }
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn modbus_two_way_with_transaction_ids_and_pipelining() {
    let reqs = Arc::new(AtomicUsize::new(0));
    let plc = mock_plc(Arc::clone(&reqs)).await;
    let (siem_port, _log) = siem().await;
    let pair = start_pair(opts("modbus", plc, siem_port)).await;
    let mut m = connect_master(pair.master_port).await;

    // Sequential polls across buckets 16 / 32 / 64 and several unit ids.
    for (i, n) in [1u16, 5, 6, 13, 14, 29].iter().enumerate() {
        let tid = 0x1000 + i as u16;
        let unit = 1 + (i % 3) as u8;
        m.write_all(&read_req(tid, unit, 100, *n)).await.unwrap();
        check_resp(&read_resp(&mut m).await, tid, unit, 100, *n);
    }
    // Pipelined: five requests in one write, answered in order.
    let mut burst = Vec::new();
    for k in 0..5u16 {
        burst.extend_from_slice(&read_req(0x2000 + k, 7, k * 10, 2));
    }
    m.write_all(&burst).await.unwrap();
    for k in 0..5u16 {
        check_resp(&read_resp(&mut m).await, 0x2000 + k, 7, k * 10, 2);
    }
    assert_eq!(reqs.load(Ordering::SeqCst), 11);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dnp3_two_way_multi_block() {
    let os = mock_outstation().await;
    let (siem_port, _log) = siem().await;
    let pair = start_pair(opts("dnp3", os, siem_port)).await;
    let mut m = connect_master(pair.master_port).await;
    let user: Vec<u8> = (0..40).collect();
    let mut sealed = vec![0xC4, 10, 0, 1, 0]; // ctrl, dest 10, src 1
    sealed.extend_from_slice(&user);
    m.write_all(&dnp3::rebuild(&sealed).unwrap()).await.unwrap();
    let mut f = vec![0u8; 10];
    timeout(Duration::from_secs(5), m.read_exact(&mut f)).await.unwrap().unwrap();
    f.resize(dnp3::total_frame_len(f[2]).unwrap(), 0);
    m.read_exact(&mut f[10..]).await.unwrap();
    let (h, back) = dnp3::strip(&f).unwrap();
    assert_eq!((h.source, h.destination), (10, 1));
    assert_eq!(&back[dnp3::SEALED_HEADER_SIZE..], &user[..]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tampered_frame_is_dropped_and_reported() {
    let reqs = Arc::new(AtomicUsize::new(0));
    let plc = mock_plc(Arc::clone(&reqs)).await;
    let (siem_port, log) = siem().await;
    let mut o = opts("modbus", plc, siem_port);
    o.mitm = Some(Box::new(|up| Box::pin(tunnel_mitm(up, |n, mut env| {
        if n == 0 {
            env[24 + 100] ^= 0x01; // flip one ciphertext bit in the first request
        }
        vec![env]
    }))));
    let pair = start_pair(o).await;
    let mut m = connect_master(pair.master_port).await;
    m.write_all(&read_req(1, 1, 0, 1)).await.unwrap();
    m.write_all(&read_req(2, 1, 0, 1)).await.unwrap();
    // Only the untouched request is answered.
    check_resp(&read_resp(&mut m).await, 2, 1, 0, 1);
    sleep(Duration::from_millis(200)).await;
    assert_eq!(reqs.load(Ordering::SeqCst), 1, "tampered request must never reach the PLC");
    assert!(has_event(&log, "AUTH_FAIL"), "SIEM must receive AUTH_FAIL");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replayed_frame_is_dropped_and_reported() {
    let reqs = Arc::new(AtomicUsize::new(0));
    let plc = mock_plc(Arc::clone(&reqs)).await;
    let (siem_port, log) = siem().await;
    let mut o = opts("modbus", plc, siem_port);
    o.mitm = Some(Box::new(|up| Box::pin(tunnel_mitm(up, |n, env| {
        if n == 0 { vec![env.clone(), env] } else { vec![env] } // send the first request twice
    }))));
    let pair = start_pair(o).await;
    let mut m = connect_master(pair.master_port).await;
    m.write_all(&read_req(9, 1, 0, 1)).await.unwrap();
    check_resp(&read_resp(&mut m).await, 9, 1, 0, 1);
    m.write_all(&read_req(10, 1, 0, 1)).await.unwrap();
    check_resp(&read_resp(&mut m).await, 10, 1, 0, 1);
    sleep(Duration::from_millis(200)).await;
    assert_eq!(reqs.load(Ordering::SeqCst), 2, "the replayed copy must not reach the PLC");
    assert!(has_event(&log, "REPLAY"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rekey_under_continuous_polling_loses_nothing() {
    let reqs = Arc::new(AtomicUsize::new(0));
    let plc = mock_plc(Arc::clone(&reqs)).await;
    let (siem_port, log) = siem().await;
    let mut o = opts("modbus", plc, siem_port);
    o.rekey_secs = 1;
    let pair = start_pair(o).await;
    let mut m = connect_master(pair.master_port).await;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(3500);
    let mut tid: u16 = 0;
    while tokio::time::Instant::now() < deadline {
        tid = tid.wrapping_add(1);
        m.write_all(&read_req(tid, 1, tid % 50, 3)).await.unwrap();
        check_resp(&read_resp(&mut m).await, tid, 1, tid % 50, 3);
        sleep(Duration::from_millis(10)).await;
    }
    assert!(tid > 100, "polled {} times", tid);
    assert!(!has_event(&log, "AUTH_FAIL"), "no frame may fail across rekeys");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_psk_never_opens_the_link() {
    let reqs = Arc::new(AtomicUsize::new(0));
    let plc = mock_plc(Arc::clone(&reqs)).await;
    let (siem_port, log) = siem().await;
    let mut o = opts("modbus", plc, siem_port);
    o.psk_client = PSK_B;
    let pair = start_pair(o).await;
    sleep(Duration::from_millis(1500)).await;
    assert!(has_event(&log, "KEM_AUTH_FAIL"), "server side must report KEM_AUTH_FAIL");
    assert!(TcpStream::connect(("127.0.0.1", pair.master_port)).await.is_err(),
        "client side must not accept master connections without an authenticated key");
    assert_eq!(reqs.load(Ordering::SeqCst), 0);
}

/// A server offering a suite below the client's policy (here the default,
/// FrodoKEM-1344-SHAKE only) never gets a key: the link stays closed and the
/// client reports KEM_SUITE_REJECTED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn suite_below_policy_never_opens_the_link() {
    let reqs = Arc::new(AtomicUsize::new(0));
    let plc = mock_plc(Arc::clone(&reqs)).await;
    let (siem_port, log) = siem().await;
    let mut o = opts("modbus", plc, siem_port);
    o.server_suite = Some("FrodoKEM-640-SHAKE");
    let pair = start_pair(o).await;
    sleep(Duration::from_millis(1500)).await;
    assert!(has_event(&log, "KEM_SUITE_REJECTED"), "client side must report KEM_SUITE_REJECTED");
    assert!(TcpStream::connect(("127.0.0.1", pair.master_port)).await.is_err(),
        "client side must not accept master connections without an authenticated key");
    assert_eq!(reqs.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleted_frame_is_reported_as_a_gap() {
    let reqs = Arc::new(AtomicUsize::new(0));
    let plc = mock_plc(Arc::clone(&reqs)).await;
    let (siem_port, log) = siem().await;
    let mut o = opts("modbus", plc, siem_port);
    o.mitm = Some(Box::new(|up| Box::pin(tunnel_mitm(up, |n, env| {
        if n == 1 { vec![] } else { vec![env] } // silently delete the second request
    }))));
    let pair = start_pair(o).await;
    let mut m = connect_master(pair.master_port).await;
    m.write_all(&read_req(1, 1, 0, 1)).await.unwrap();
    check_resp(&read_resp(&mut m).await, 1, 1, 0, 1);
    m.write_all(&read_req(2, 1, 0, 1)).await.unwrap(); // deleted in transit
    m.write_all(&read_req(3, 1, 0, 1)).await.unwrap();
    check_resp(&read_resp(&mut m).await, 3, 1, 0, 1);
    sleep(Duration::from_millis(200)).await;
    assert_eq!(reqs.load(Ordering::SeqCst), 2);
    assert!(has_event(&log, "FRAME_GAP"), "deleting a frame must raise FRAME_GAP");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unauthenticated_tunnel_never_reaches_the_device() {
    let reqs = Arc::new(AtomicUsize::new(0));
    let conns = Arc::new(AtomicUsize::new(0));
    let plc = mock_plc_counting(Arc::clone(&reqs), Arc::clone(&conns)).await;
    let (siem_port, log) = siem().await;
    let pair = start_pair(opts("modbus", plc, siem_port)).await;
    let mut m = connect_master(pair.master_port).await; // key exchange done
    m.write_all(&read_req(1, 1, 0, 1)).await.unwrap();
    check_resp(&read_resp(&mut m).await, 1, 1, 0, 1);
    let legit = conns.load(Ordering::SeqCst); // the real master's device connection

    // An attacker on the tunnel network opens 20 tunnels with forged proofs.
    for _ in 0..20 {
        let mut t = TcpStream::connect(("127.0.0.1", pair.tunnel_port)).await.unwrap();
        let mut hello = b"LSH2".to_vec();
        hello.push(0x01);
        hello.extend_from_slice(&[0x42; 16]);
        t.write_all(&hello).await.unwrap();
        let mut reply = [0u8; 21];
        t.read_exact(&mut reply).await.unwrap();
        t.write_all(&[0u8; 32]).await.unwrap(); // proof without the key
        let mut rest = [0u8; 1];
        let closed = timeout(Duration::from_secs(2), t.read(&mut rest)).await.unwrap();
        assert!(matches!(closed, Ok(0) | Err(_)), "gateway must close the forged tunnel");
    }
    sleep(Duration::from_millis(200)).await;
    assert_eq!(conns.load(Ordering::SeqCst), legit, "the PLC must never be contacted for a forged tunnel");
    assert!(has_event(&log, "TUNNEL_AUTH_FAIL"));
}
