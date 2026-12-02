//! Capacity-planning benchmark for NAPQES (v8 block, v8 stream, hybrid KEM).
//! Source of the measurements in docs/NAPQES_USE_CASES_AND_AZURE_SIZING.md.
//! Run: cargo run --release --features experimental-stream --example capacity_bench
use napqes::{kem, NapqesKey, PadProfile, encrypt_bytes_v8_key, decrypt_bytes_v8_key,
             encrypt_bytes_v8_with_profile_key, encrypt_stream_ae_v8_key, decrypt_stream_ae_v8_key};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};

struct Counting;
static CUR: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = System.alloc(l);
        if !p.is_null() { let c = CUR.fetch_add(l.size(), Relaxed) + l.size(); PEAK.fetch_max(c, Relaxed); }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) { System.dealloc(p, l); CUR.fetch_sub(l.size(), Relaxed); }
}
#[global_allocator]
static A: Counting = Counting;

fn peak_of<F: FnOnce() -> R, R>(f: F) -> (R, usize) {
    let base = CUR.load(Relaxed); PEAK.store(base, Relaxed);
    let r = f(); (r, PEAK.load(Relaxed) - base)
}
/// Run f repeatedly for at least `budget`; return mean seconds/op.
fn time<F: FnMut()>(budget: Duration, mut f: F) -> f64 {
    f(); // warm-up
    let (mut n, t0) = (0u64, Instant::now());
    while t0.elapsed() < budget { f(); n += 1; }
    t0.elapsed().as_secs_f64() / n as f64
}
fn text(n: usize) -> String {
    use rand::Rng; let mut r = rand::thread_rng();
    (0..n).map(|_| r.gen_range(0x20u8..0x7f) as char).collect()
}

fn main() {
    let b = Duration::from_millis(1500);
    let key = NapqesKey::generate().unwrap();
    println!("== block v8 (Bucket profile), single core, ASCII plaintext ==");
    println!("size_B,ct_B,expansion,enc_us,dec_us,enc_ops_s,dec_ops_s,enc_MiB_s,enc_peak_heap_B,dec_peak_heap_B");
    for &n in &[8usize, 20, 32, 128, 255, 256, 512, 1024, 2048, 4096, 16384, 65000] {
        let m = text(n);
        let (ct, pe) = peak_of(|| encrypt_bytes_v8_key(&m, &key, b"").unwrap());
        let (_, pd) = peak_of(|| decrypt_bytes_v8_key(&ct, &key, b"").unwrap());
        let te = time(b, || { std::hint::black_box(encrypt_bytes_v8_key(&m, &key, b"").unwrap()); });
        let td = time(b, || { std::hint::black_box(decrypt_bytes_v8_key(&ct, &key, b"").unwrap()); });
        println!("{n},{},{:.2},{:.1},{:.1},{:.0},{:.0},{:.3},{pe},{pd}", ct.len(), ct.len() as f64 / n as f64,
                 te * 1e6, td * 1e6, 1.0 / te, 1.0 / td, n as f64 / te / 1048576.0);
    }
    println!("== block v8 Frame(F), short command ==");
    println!("F,msg_B,ct_B,enc_us,dec_us");
    for &f in &[256u32, 1024] {
        let m = text(40);
        let ct = encrypt_bytes_v8_with_profile_key(&m, &key, b"", PadProfile::Frame(f)).unwrap();
        let te = time(b, || { std::hint::black_box(encrypt_bytes_v8_with_profile_key(&m, &key, b"", PadProfile::Frame(f)).unwrap()); });
        let td = time(b, || { std::hint::black_box(decrypt_bytes_v8_key(&ct, &key, b"").unwrap()); });
        println!("{f},40,{},{:.1},{:.1}", ct.len(), te * 1e6, td * 1e6);
    }
    println!("== stream AE v8 (experimental), 1 MiB ASCII, single core ==");
    println!("frame,ct_B,expansion,enc_MiB_s,dec_MiB_s,enc_peak_heap_B,dec_peak_heap_B");
    let big = text(1 << 20);
    for &f in &[128u32, 1024, 16384] {
        let t0 = Instant::now();
        let (ct, pe) = peak_of(|| encrypt_stream_ae_v8_key(&big, &key, b"", f).unwrap());
        let te = t0.elapsed().as_secs_f64();
        let t1 = Instant::now();
        let (_, pd) = peak_of(|| decrypt_stream_ae_v8_key(&ct, &key, b"").unwrap());
        let td = t1.elapsed().as_secs_f64();
        println!("{f},{},{:.2},{:.3},{:.3},{pe},{pd}", ct.len(), ct.len() as f64 / big.len() as f64, 1.0 / te, 1.0 / td);
    }
    println!("== key management ==");
    println!("op,us,peak_heap_B");
    let (_, p) = peak_of(|| NapqesKey::generate().unwrap());
    println!("NapqesKey::generate,{:.1},{p}", time(b, || { std::hint::black_box(NapqesKey::generate().unwrap()); }) * 1e6);
    let (pk, sk) = kem::keygen_hybrid();
    let (ctk, _) = kem::encapsulate_hybrid(&pk).unwrap();
    let (_, p) = peak_of(|| kem::keygen_hybrid());
    println!("keygen_hybrid,{:.1},{p}", time(b, || { std::hint::black_box(kem::keygen_hybrid()); }) * 1e6);
    let (_, p) = peak_of(|| kem::encapsulate_hybrid(&pk).unwrap());
    println!("encapsulate_hybrid,{:.1},{p}", time(b, || { std::hint::black_box(kem::encapsulate_hybrid(&pk).unwrap()); }) * 1e6);
    let (_, p) = peak_of(|| kem::decapsulate_hybrid(&ctk, &sk).unwrap());
    println!("decapsulate_hybrid,{:.1},{p}", time(b, || { std::hint::black_box(kem::decapsulate_hybrid(&ctk, &sk).unwrap()); }) * 1e6);
    println!("sizes: hybrid pk={} ct={}", pk.len(), ctk.len());

    println!("== multi-core scaling, block encrypt 1024 B ==");
    println!("threads,total_ops_s,per_thread_ops_s");
    let m = text(1024);
    let ncpu = std::thread::available_parallelism().unwrap().get();
    for &t in &[1usize, 2, 4, 8, ncpu] {
        let dur = Duration::from_secs(3);
        let total: u64 = std::thread::scope(|s| {
            let hs: Vec<_> = (0..t).map(|_| s.spawn(|| {
                let (mut n, t0) = (0u64, Instant::now());
                while t0.elapsed() < dur { std::hint::black_box(encrypt_bytes_v8_key(&m, &key, b"").unwrap()); n += 1; }
                n })).collect();
            hs.into_iter().map(|h| h.join().unwrap()).sum()
        });
        let ops = total as f64 / dur.as_secs_f64();
        println!("{t},{ops:.0},{:.0}", ops / t as f64);
    }
}
