//! End-to-end LegacyShield link benchmark (Modbus TCP and DNP3 over TCP).
//!
//! Runs the real gateway pair (`napqes::gateway`) in-process over loopback TCP:
//!
//! ```text
//! master ──► client-side GW ══ NAPQES tunnel ══► server-side GW ──► mock PLC
//! ```
//!
//! and compares it with the master talking to the mock PLC directly. Keys come
//! from the PSK-authenticated FrodoKEM-640-SHAKE exchange, as in production.
//!
//! What it measures, per scenario: round-trip time (RTT) percentiles, jitter
//! (standard deviation and p99 − p50), achieved poll rate, and NAPQES bytes on
//! the wire per poll. Loopback removes the network, so the "added latency"
//! figures isolate what the gateway pair itself costs; add your link's own
//! serialization and propagation delay on top (see the link-budget table).
//!
//! Usage: `cargo run --release --example ot_link_bench -- [--quick] [--out DIR]`
//! Writes `ot_link_bench.json` and `ot_link_bench.csv` to DIR (default `.`).

use std::sync::Arc;

use tokio::sync::Barrier;
use std::time::{Duration, Instant};

use napqes::gateway::{self, GatewayConfig};
use napqes::protocols::dnp3;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::sleep;

const PSK: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// NAPQES v8 bucket for a sealed payload of `n` bytes (smallest power of two
/// strictly greater than n, minimum 16).
fn bucket(n: usize) -> usize {
    let mut b = 16;
    while b <= n {
        b *= 2;
    }
    b
}

/// Bytes of one gateway envelope on the tunnel: 24-byte header + NAPQES blob.
fn envelope_bytes(sealed_len: usize) -> usize {
    24 + 160 * bucket(sealed_len) + 368
}

// ─── Mocks ───────────────────────────────────────────────────────────────────

async fn mock_plc() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            s.set_nodelay(true).unwrap();
            tokio::spawn(async move {
                let mut h = [0u8; 7];
                let mut out = Vec::with_capacity(300);
                while s.read_exact(&mut h).await.is_ok() {
                    let len = u16::from_be_bytes([h[4], h[5]]) as usize;
                    let mut pdu = vec![0u8; len - 1];
                    if s.read_exact(&mut pdu).await.is_err() {
                        return;
                    }
                    let start = u16::from_be_bytes([pdu[1], pdu[2]]);
                    let n = u16::from_be_bytes([pdu[3], pdu[4]]);
                    out.clear();
                    out.extend_from_slice(&[h[0], h[1], 0, 0]);
                    out.extend_from_slice(&(3 + 2 * n).to_be_bytes());
                    out.extend_from_slice(&[h[6], 0x03, (2 * n) as u8]);
                    for i in 0..n {
                        out.extend_from_slice(&start.wrapping_add(i).to_be_bytes());
                    }
                    if s.write_all(&out).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

async fn mock_outstation() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            s.set_nodelay(true).unwrap();
            tokio::spawn(async move {
                loop {
                    let mut f = vec![0u8; 10];
                    if s.read_exact(&mut f).await.is_err() {
                        return;
                    }
                    f.resize(dnp3::total_frame_len(f[2]).unwrap(), 0);
                    if s.read_exact(&mut f[10..]).await.is_err() {
                        return;
                    }
                    let (h, _) = dnp3::strip(&f).unwrap();
                    let mut reply = vec![0x44];
                    reply.extend_from_slice(&h.source.to_le_bytes());
                    reply.extend_from_slice(&h.destination.to_le_bytes());
                    // Response with a few analog values: 40 bytes of user data.
                    reply.extend_from_slice(&[0xC0, 0xC0, 0x81, 0x00, 0x00]);
                    reply.extend_from_slice(&[0x1E, 0x01, 0x00, 0x00, 0x07]);
                    reply.extend((0..30u8).map(|i| i.wrapping_mul(7)));
                    if s.write_all(&dnp3::rebuild(&reply).unwrap()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

// ─── Gateway pair ────────────────────────────────────────────────────────────

/// Start a gateway pair for `protocol` in front of `target`; returns the
/// client-side listening port once the authenticated key exchange is done.
async fn start_pair(protocol: &str, target: u16, rekey_secs: u64) -> u16 {
    let (tunnel, kem, master) = (free_port(), free_port(), free_port());
    let server: GatewayConfig = serde_json::from_value(serde_json::json!({
        "role": "server", "protocols": [protocol],
        format!("{}_tunnel_listen", protocol): format!("127.0.0.1:{}", tunnel),
        format!("{}_target", protocol): format!("127.0.0.1:{}", target),
        "kem_listen_addr": format!("127.0.0.1:{}", kem), "kem_psk_hex": PSK,
    })).unwrap();
    let client: GatewayConfig = serde_json::from_value(serde_json::json!({
        "role": "client", "protocols": [protocol],
        format!("{}_listen", protocol): format!("127.0.0.1:{}", master),
        format!("{}_tunnel_peer", protocol): format!("127.0.0.1:{}", tunnel),
        "kem_peer_addr": format!("127.0.0.1:{}", kem), "kem_psk_hex": PSK,
        "kem_rekey_interval_secs": rekey_secs,
    })).unwrap();
    tokio::spawn(async move { let _ = gateway::run(server).await; });
    sleep(Duration::from_millis(100)).await;
    tokio::spawn(async move { let _ = gateway::run(client).await; });
    for _ in 0..200 {
        if TcpStream::connect(("127.0.0.1", master)).await.is_ok() {
            return master;
        }
        sleep(Duration::from_millis(25)).await;
    }
    panic!("gateway pair did not start");
}

// ─── Masters ─────────────────────────────────────────────────────────────────

async fn connect(port: u16) -> TcpStream {
    let s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.set_nodelay(true).unwrap();
    s
}

/// One Modbus FC 0x03 poll of `n` registers; returns the RTT.
async fn modbus_poll(s: &mut TcpStream, tid: u16, n: u16, buf: &mut Vec<u8>) -> Duration {
    let mut req = [0u8; 12];
    req[..2].copy_from_slice(&tid.to_be_bytes());
    req[4..7].copy_from_slice(&[0, 6, 1]);
    req[7] = 0x03;
    req[10..12].copy_from_slice(&n.to_be_bytes());
    let t0 = Instant::now();
    s.write_all(&req).await.unwrap();
    let mut h = [0u8; 7];
    s.read_exact(&mut h).await.unwrap();
    let len = u16::from_be_bytes([h[4], h[5]]) as usize;
    buf.resize(len - 1, 0);
    s.read_exact(buf).await.unwrap();
    let rtt = t0.elapsed();
    assert_eq!(u16::from_be_bytes([h[0], h[1]]), tid, "transaction id mismatch");
    assert_eq!(buf[1] as u16, 2 * n, "register count mismatch");
    rtt
}

async fn dnp3_poll(s: &mut TcpStream) -> Duration {
    let user = [0xC0, 0xC0, 0x01, 0x3C, 0x02, 0x06, 0x3C, 0x03, 0x06, 0x3C, 0x04, 0x06, 0x3C, 0x01, 0x06];
    let mut sealed = vec![0xC4, 10, 0, 1, 0];
    sealed.extend_from_slice(&user);
    let req = dnp3::rebuild(&sealed).unwrap();
    let t0 = Instant::now();
    s.write_all(&req).await.unwrap();
    let mut f = vec![0u8; 10];
    s.read_exact(&mut f).await.unwrap();
    f.resize(dnp3::total_frame_len(f[2]).unwrap(), 0);
    s.read_exact(&mut f[10..]).await.unwrap();
    t0.elapsed()
}

// ─── Statistics ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone, serde::Serialize)]
struct Row {
    scenario: String,
    path: String,
    registers: u16,
    target_rate_hz: f64,
    samples: usize,
    achieved_rate_hz: f64,
    rtt_mean_ms: f64,
    rtt_p50_ms: f64,
    rtt_p99_ms: f64,
    rtt_p999_ms: f64,
    rtt_max_ms: f64,
    jitter_stdev_ms: f64,
    jitter_p99_minus_p50_ms: f64,
    request_bytes_plain: usize,
    response_bytes_plain: usize,
    request_bytes_tunnel: usize,
    response_bytes_tunnel: usize,
}

fn stats(scenario: &str, path: &str, regs: u16, rate: f64, rtts: &[Duration], wall: Duration, bytes: (usize, usize, usize, usize)) -> Row {
    let mut ms: Vec<f64> = rtts.iter().map(|d| d.as_secs_f64() * 1e3).collect();
    ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = ms.len();
    let pct = |p: f64| ms[((p * (n as f64 - 1.0)).round() as usize).min(n - 1)];
    let mean = ms.iter().sum::<f64>() / n as f64;
    let var = ms.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n as f64;
    Row {
        scenario: scenario.into(),
        path: path.into(),
        registers: regs,
        target_rate_hz: rate,
        samples: n,
        achieved_rate_hz: n as f64 / wall.as_secs_f64(),
        rtt_mean_ms: mean,
        rtt_p50_ms: pct(0.50),
        rtt_p99_ms: pct(0.99),
        rtt_p999_ms: pct(0.999),
        rtt_max_ms: ms[n - 1],
        jitter_stdev_ms: var.sqrt(),
        jitter_p99_minus_p50_ms: pct(0.99) - pct(0.50),
        request_bytes_plain: bytes.0,
        response_bytes_plain: bytes.1,
        request_bytes_tunnel: bytes.2,
        response_bytes_tunnel: bytes.3,
    }
}

fn modbus_bytes(n: u16, tunnel: bool) -> (usize, usize, usize, usize) {
    let req_plain = 12;
    let resp_plain = 9 + 2 * n as usize;
    // Compact sealed form: tid(2) + unit(1) + PDU.
    let (req_sealed, resp_sealed) = (8, 5 + 2 * n as usize);
    if tunnel {
        (req_plain, resp_plain, envelope_bytes(req_sealed), envelope_bytes(resp_sealed))
    } else {
        (req_plain, resp_plain, 0, 0)
    }
}

/// Poll `samples` times at `rate` Hz (0 = back-to-back) after a warm-up.
async fn modbus_run(port: u16, n: u16, rate: f64, samples: usize) -> (Vec<Duration>, Duration) {
    let mut s = connect(port).await;
    let mut buf = Vec::new();
    for i in 0..200u16 {
        modbus_poll(&mut s, i, n, &mut buf).await;
    }
    let period = if rate > 0.0 { Some(Duration::from_secs_f64(1.0 / rate)) } else { None };
    let mut rtts = Vec::with_capacity(samples);
    let start = Instant::now();
    let mut next = Instant::now();
    for i in 0..samples {
        rtts.push(modbus_poll(&mut s, i as u16, n, &mut buf).await);
        if let Some(p) = period {
            next += p;
            let now = Instant::now();
            if next > now {
                // Coarse sleep, then spin the last stretch: OS timers are ~1-15 ms.
                if next - now > Duration::from_millis(3) {
                    sleep(next - now - Duration::from_millis(2)).await;
                }
                while Instant::now() < next {
                    std::hint::spin_loop();
                }
            }
        }
    }
    (rtts, start.elapsed())
}

/// Concurrent-master variant: warm up, wait for every master at `barrier`,
/// then poll back-to-back for `window`. Returns this master's RTTs.
async fn modbus_window(port: u16, n: u16, barrier: Arc<Barrier>, window: Duration) -> Vec<Duration> {
    let mut s = connect(port).await;
    let mut buf = Vec::new();
    for i in 0..200u16 {
        modbus_poll(&mut s, i, n, &mut buf).await;
    }
    barrier.wait().await;
    let end = Instant::now() + window;
    let mut rtts = Vec::new();
    let mut tid = 0u16;
    while Instant::now() < end {
        tid = tid.wrapping_add(1);
        rtts.push(modbus_poll(&mut s, tid, n, &mut buf).await);
    }
    rtts
}

// ─── Main ────────────────────────────────────────────────────────────────────

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let quick = args.iter().any(|a| a == "--quick");
    let out_dir = args.iter().position(|a| a == "--out").map(|i| args[i + 1].clone()).unwrap_or_else(|| ".".into());
    let k = if quick { 5 } else { 1 }; // sample-count divisor

    eprintln!("ot_link_bench: {} logical CPUs, {}", std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0),
        if quick { "quick mode" } else { "full mode" });
    let plc = mock_plc().await;
    let ls = start_pair("modbus", plc, 0).await;
    let mut rows = Vec::new();

    // 1. Closed loop (back-to-back polls): worst-case CPU, latency floor.
    for &n in &[1u16, 5, 13, 29, 61, 125] {
        for (path, port) in [("direct", plc), ("legacyshield", ls)] {
            if path == "direct" && n != 5 && n != 125 {
                continue;
            }
            let (rtts, wall) = modbus_run(port, n, 0.0, 5000 / k).await;
            let r = stats("closed_loop", path, n, 0.0, &rtts, wall, modbus_bytes(n, path != "direct"));
            eprintln!("closed loop  {:>12} n={:<3} p50={:.3} p99={:.3} max={:.3} ms  {:.0} polls/s",
                path, n, r.rtt_p50_ms, r.rtt_p99_ms, r.rtt_max_ms, r.achieved_rate_hz);
            rows.push(r);
        }
    }

    // 2. Paced polling at typical control rates.
    for &(rate, samples) in &[(10.0, 600 / k), (100.0, 3000 / k)] {
        for (path, port) in [("direct", plc), ("legacyshield", ls)] {
            let (rtts, wall) = modbus_run(port, 5, rate, samples).await;
            let r = stats("paced", path, 5, rate, &rtts, wall, modbus_bytes(5, path != "direct"));
            eprintln!("paced {:>5} Hz {:>12} n=5   p50={:.3} p99={:.3} max={:.3} ms jitter(sd)={:.3}",
                rate, path, r.rtt_p50_ms, r.rtt_p99_ms, r.rtt_max_ms, r.jitter_stdev_ms);
            rows.push(r);
        }
    }

    // 3. Concurrent masters, closed loop, 5 registers, synchronized window.
    let window = Duration::from_secs(if quick { 2 } else { 5 });
    for &masters in &[1usize, 4, 16, 64] {
        let barrier = Arc::new(Barrier::new(masters));
        let handles: Vec<_> = (0..masters)
            .map(|_| tokio::spawn(modbus_window(ls, 5, Arc::clone(&barrier), window)))
            .collect();
        let mut all = Vec::new();
        for h in handles {
            all.extend(h.await.unwrap());
        }
        let r = stats(&format!("concurrent_{}_masters", masters), "legacyshield", 5, 0.0, &all, window, modbus_bytes(5, true));
        eprintln!("{:>3} masters  aggregate {:.0} polls/s  p50={:.3} p99={:.3} ms",
            masters, r.achieved_rate_hz, r.rtt_p50_ms, r.rtt_p99_ms);
        rows.push(r);
    }

    // 4. Continuous 100 Hz polling across live rekeys (every 2 s).
    let ls_rk = start_pair("modbus", plc, 2).await;
    let (rtts, wall) = modbus_run(ls_rk, 5, 100.0, 2000 / k).await;
    let r = stats("rekey_every_2s", "legacyshield", 5, 100.0, &rtts, wall, modbus_bytes(5, true));
    eprintln!("rekey/2s 100 Hz  p50={:.3} p99={:.3} max={:.3} ms ({} polls, none lost)",
        r.rtt_p50_ms, r.rtt_p99_ms, r.rtt_max_ms, r.samples);
    rows.push(r);

    // 5. DNP3 integrity poll (15-byte request, 40-byte response).
    let os = mock_outstation().await;
    let ls_d = start_pair("dnp3", os, 0).await;
    for (path, port) in [("direct", os), ("legacyshield", ls_d)] {
        let mut s = connect(port).await;
        for _ in 0..200 {
            dnp3_poll(&mut s).await;
        }
        let t0 = Instant::now();
        let mut rtts = Vec::new();
        for _ in 0..(3000 / k) {
            rtts.push(dnp3_poll(&mut s).await);
        }
        let bytes = if path == "direct" { (27, 59, 0, 0) } else { (27, 59, envelope_bytes(5 + 15), envelope_bytes(5 + 40)) };
        let r = stats("dnp3_closed_loop", path, 0, 0.0, &rtts, t0.elapsed(), bytes);
        eprintln!("dnp3 {:>12}  p50={:.3} p99={:.3} max={:.3} ms", path, r.rtt_p50_ms, r.rtt_p99_ms, r.rtt_max_ms);
        rows.push(r);
    }

    // Output.
    let _ = std::fs::create_dir_all(&out_dir);
    let json = serde_json::json!({
        "tool": "ot_link_bench",
        "napqes_version": env!("CARGO_PKG_VERSION"),
        "quick": quick,
        "logical_cpus": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0),
        "os": std::env::consts::OS,
        "rows": rows,
    });
    std::fs::write(format!("{}/ot_link_bench.json", out_dir), serde_json::to_string_pretty(&json).unwrap()).unwrap();
    let mut csv = String::from("scenario,path,registers,target_rate_hz,samples,achieved_rate_hz,rtt_mean_ms,rtt_p50_ms,rtt_p99_ms,rtt_p999_ms,rtt_max_ms,jitter_stdev_ms,jitter_p99_minus_p50_ms,request_bytes_plain,response_bytes_plain,request_bytes_tunnel,response_bytes_tunnel\n");
    for r in &rows {
        csv += &format!("{},{},{},{},{},{:.1},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4},{},{},{},{}\n",
            r.scenario, r.path, r.registers, r.target_rate_hz, r.samples, r.achieved_rate_hz, r.rtt_mean_ms,
            r.rtt_p50_ms, r.rtt_p99_ms, r.rtt_p999_ms, r.rtt_max_ms, r.jitter_stdev_ms, r.jitter_p99_minus_p50_ms,
            r.request_bytes_plain, r.response_bytes_plain, r.request_bytes_tunnel, r.response_bytes_tunnel);
    }
    std::fs::write(format!("{}/ot_link_bench.csv", out_dir), csv).unwrap();
    eprintln!("wrote {}/ot_link_bench.json and .csv", out_dir);
    std::process::exit(0);
}
