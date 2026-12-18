# NAPQES: Use Cases, CPU/RAM Consumption and Azure Cost

Written for: solution architects, infrastructure leads and budget owners who
want to know where NAPQES fits, what hardware it needs and what it costs to
run on a public cloud (Azure is used as the price reference).

All performance numbers below were **measured** on 2026-11-26 with the Rust
core (`libnapqes`, v8 wire format, default key `K = 13`). Azure prices come
from the Azure Retail Prices API on the same date. Where a number is an
estimate rather than a measurement, the text says so.

---

## 1. Key takeaways

1. **NAPQES is a message cipher, not a bulk cipher.** It is designed for short,
   high-value messages (commands, telemetry, signals, wrapped keys) where
   hiding the *length* of the message matters. It is not designed for files,
   backups or video.
2. **The ciphertext is large: exactly 160 bytes per padded character.** A
   message is first padded up to a size bucket (the next power of two above
   its length), and every padded character becomes 160 bytes. In practice the
   ciphertext is **160× to 320× the plaintext**. A 40-byte command becomes
   about 10–41 KB on the wire.
3. **Because of this, network and storage dominate the bill, not CPU.** For a
   message just under 1 KB (512–1,023 bytes), the CPU cost of encrypting one
   million messages on Azure is
   about €0.64. Sending those million ciphertexts out of Azure costs about
   €12.80.
4. **CPU per message is moderate, RAM is negligible.** One Azure vCPU
   encrypts about 650 messages of 32–63 bytes per second, or about 40 messages
   of 512–1023 bytes. Peak memory per operation is about 1.1 KB per padded
   character, i.e. 20 KB to 74 MB depending on size. RAM is never the limiting
   factor.
5. **Typical deployments are cheap in compute.** An OT gateway for 2,000 PLCs,
   or a command-and-control hub for 300 platforms, fits on two 2-vCPU VMs
   (about €186/month pay-as-you-go, about €73/month with a 3-year
   reservation). The bandwidth bill is usually larger than that.
6. **For bulk data, wrap the keys, not the data.** Use NAPQES to protect the
   small data keys, and encrypt the data itself with ChaCha20-Poly1305
   (section 5.5). Encrypting 1 TiB directly with NAPQES would need about
   7,600 vCPU-hours and produce 160 TiB of ciphertext.

---

## 2. How NAPQES consumes resources

### 2.1 The size bucket drives everything

NAPQES pads every message up to a bucket before encrypting it. With the
default profile, the bucket is the **smallest power of two strictly greater
than the message length** (minimum 16). CPU time, memory and ciphertext size
all depend on the bucket only, not on the exact message length.

| Message length (bytes) | Bucket | Ciphertext size |
|---|---:|---:|
| 0–15 | 16 | 2.9 KB |
| 16–31 | 32 | 5.5 KB |
| 32–63 | 64 | 10.6 KB |
| 128–255 | 256 | 41.3 KB |
| 256–511 | 512 | 82.3 KB |
| 512–1,023 | 1,024 | 164 KB |
| 1,024–2,047 | 2,048 | 328 KB |
| 4,096–8,191 | 8,192 | 1.3 MB |
| 32,768–65,535 | 65,536 | 10.5 MB |

Formula: **ciphertext bytes = 160 × bucket + 368**.

The maximum message size in block mode is 65,535 characters. Binary data is
carried one byte per character (as the OT gateway does), so the table
applies to bytes too.

> **Practical tip: stay just under a power of two.** A 255-byte record and
> a 256-byte record differ by one byte, but the 256-byte record falls into the
> next bucket and costs **twice** the CPU, bandwidth and storage. When you
> design a message schema, cap records at 2ⁿ − 1 bytes.

### 2.2 Padding profiles

| Profile | What it does | When to use it |
|---|---|---|
| `Bucket` (default) | Next power of two | General use. A passive observer learns at most 3.7 bits about the message length. |
| `Frame(F)` | Every message padded to the same size `F` | When even the size class must not leak (command-and-control, trading signals). An observer learns nothing about the length. Every message pays the cost of size `F`. |

### 2.3 Rules of thumb (one modern CPU core)

| Resource | Encrypt | Decrypt |
|---|---|---|
| CPU time | ≈ 16–18 µs per padded character | ≈ 4–6 µs per padded character |
| Peak memory | ≈ 1.1 KB per padded character | ≈ 0.5 KB per padded character |
| Scaling | Linear with the bucket; near-linear with cores (no shared state) | Same |

Decryption is about 3–4× cheaper than encryption. Server-side designs where
the cloud mostly *decrypts* (telemetry ingestion, for example) are the
cheapest.

---

## 3. Measured performance

### 3.1 Reference machine and method

- CPU: AMD Ryzen AI 7 350 (Zen 5, 8 cores / 16 threads), 32 GB RAM, Windows 11.
- Build: `cargo build --release`, Rust core, default parameters (`K = 13`,
  `MAX_NOISE_RUN = 19`). The `NapqesKey` API is used, so key validation is
  not repeated on every call.
- Each figure is the mean over at least 1.5 s of repeated calls. Memory is
  the peak heap allocated by one call, measured with a counting allocator.
- Two full runs were made. The two runs differed by up to about 30% because
  the laptop changes clock speed with temperature. **The slower of the two
  runs is used everywhere in this document.**
- Source: [rust/examples/capacity_bench.rs](../rust/examples/capacity_bench.rs).

### 3.2 Block mode, one core

| Bucket | Example message | Encrypt (ms) | Decrypt (ms) | Peak RAM, encrypt | Peak RAM, decrypt |
|---:|---|---:|---:|---:|---:|
| 16 | 8-byte Modbus request | 0.19 | 0.05 | 20 KB | 9 KB |
| 32 | 20-byte register read | 0.63 | 0.23 | 38 KB | 17 KB |
| 64 | 32-byte data key, short command | 1.01 | 0.24 | 74 KB | 32 KB |
| 256 | 128–255-byte telemetry record | 4.54 | 1.50 | 291 KB | 127 KB |
| 512 | 256–511-byte record | 8.95 | 3.05 | 579 KB | 253 KB |
| 1,024 | 512-byte message | 16.3 | 4.2 | 1.2 MB | 0.5 MB |
| 2,048 | 1 KB message | 32.7 | 8.6 | 2.3 MB | 1.0 MB |
| 8,192 | 4 KB document | 152 | 55 | 9.2 MB | 4.0 MB |
| 65,536 | 64 KB (maximum) | 1,144 | 291 | 74 MB | 32 MB |

Fixed-frame profile, 40-byte command: `Frame(256)` takes 4.3 ms to encrypt
and 1.3 ms to decrypt (41 KB ciphertext). `Frame(1024)` takes 15.5 ms and
3.4 ms (164 KB ciphertext).

### 3.3 Multi-core scaling (1 KB messages, encrypt)

| Threads | Total messages/s | Per thread |
|---:|---:|---:|
| 1 | 25 | 25 |
| 4 | 92 | 23 |
| 8 (one per physical core) | 176 | 22 |
| 16 (with SMT) | 235 | 15 |

Scaling is near-linear up to one thread per physical core. SMT
(hyper-threading) adds only about 30%. This is why section 4 recommends
Azure VM sizes where **one vCPU is a full physical core**.

### 3.4 Key management

| Operation | Time | Peak RAM | Size on the wire |
|---|---:|---:|---|
| Generate a NAPQES key | 0.08 ms | < 1 KB | — |
| Hybrid key-pair generation (FrodoKEM + X25519) | 7.4 ms | 39 KB | public key 9,648 B |
| Hybrid encapsulation (sender) | 7.4 ms | 58 KB | ciphertext 9,752 B |
| Hybrid decapsulation (receiver) | 7.4 ms | 58 KB | — |

Key establishment is a one-off cost per session or key rotation. It is
negligible at any realistic rotation rate. Rotating keys every hour for 300
platforms costs under one CPU-minute per day.

### 3.5 Python reference implementation

The Python implementation (`napqes.py`) is 7–13× slower than Rust: 7.6 ms
to encrypt a 32-byte message, against 1.0 ms in Rust. Use it for
prototyping and demos only. Production deployments should call the Rust
core (directly, via FFI or via the C port).

---

## 4. Azure basis

### 4.1 Prices

Source: Azure Retail Prices API, region **France Central**, EUR, Linux
pay-as-you-go, retrieved 2026-11-26. These are list prices excluding VAT.
They do not include disks, public IPs, load balancers, monitoring or a
support plan. One month is 730 hours.

| Item | Unit price | Monthly |
|---|---:|---:|
| VM **F2als_v6** (2 vCPU = 2 physical cores, 4 GB) | €0.1275/h | €93 |
| VM F4als_v6 (4 vCPU, 8 GB) | €0.2549/h | €186 |
| VM F8als_v6 (8 vCPU, 16 GB) | €0.5099/h | €372 |
| VM F16als_v6 (16 vCPU, 32 GB) | €1.0198/h | €744 |
| Reservation, 1 year | about −38% | |
| Reservation, 3 years | about −61% | |
| Internet egress | first 100 GB/month free, then €0.078/GB, falling to €0.045/GB above 150 TB | |
| Ingress | free | |
| Blob storage, Hot LRS | €0.0172 per GB-month | |
| Blob storage, Cool LRS | €0.0094 per GB-month | |

**Why the Falsv6 series.** NAPQES is CPU-bound and uses very little memory.
Falsv6 gives one full AMD EPYC core per vCPU with 2 GB of RAM per vCPU, the
lowest RAM ratio available. Per euro it delivers about 20% more NAPQES
throughput than the cheaper Dalsv6 series, where a vCPU is only an SMT
thread. Memory-heavy series (E, M) bring no benefit.

### 4.2 Planning capacity per Azure vCPU

Azure EPYC (Zen 4) cores run at lower clock speeds than the reference laptop
core. This document assumes **one Falsv6 vCPU ≈ 0.65 reference-laptop
cores**. That factor is an **estimate**, not a measurement. Run
`capacity_bench` on the target VM size before you commit to a sizing
(section 8).

| Bucket | Encrypts/s per vCPU | Decrypts/s per vCPU | CPU cost per million encrypts | CPU cost per million decrypts | Egress per million messages | Hot storage per million messages, per month |
|---:|---:|---:|---:|---:|---:|---:|
| 16 | 3,360 | 11,800 | €0.01 | €0.002 | €0.23 | €0.05 |
| 32 | 1,030 | 2,880 | €0.02 | €0.01 | €0.43 | €0.09 |
| 64 | 645 | 2,750 | €0.04 | €0.01 | €0.83 | €0.18 |
| 256 | 143 | 434 | €0.18 | €0.06 | €3.23 | €0.71 |
| 512 | 73 | 213 | €0.35 | €0.12 | €6.43 | €1.42 |
| 1,024 | 40 | 155 | €0.64 | €0.16 | €12.82 | €2.82 |
| 2,048 | 20 | 76 | €1.27 | €0.33 | €25.62 | €5.64 |
| 8,192 | 4.3 | 11.7 | €5.91 | €2.15 | €102 | €22.55 |
| 65,536 | 0.6 | 2.2 | €44.5 | €11.3 | €819 | €180 |

CPU costs assume Falsv6 pay-as-you-go at a 70% average load. Egress uses
the first paid tier (€0.078/GB).

**Read the table from right to left.** For every bucket, sending a message
out of Azure costs 15–100× more than encrypting it, and storing it for a
month costs about 4× more. Deployment decisions should start with bucket
size and network topology, not with VM size.

---

## 5. Use cases with sizing and cost

Every scenario uses the following:
- Sized for a 70% target CPU load.
- Deployed as two VMs for high availability. Each VM can carry the full load
  on its own.
- Prices are pay-as-you-go, France Central.

### 5.1 OT / SCADA protection (Legacy Shield gateway)

**Situation.** Industrial controllers (PLCs, RTUs) speak Modbus TCP or DNP3
without any encryption, and they cannot be upgraded. A gateway placed in
front of the controller encrypts and authenticates every frame. Each frame
is bound to its device ID and sequence number, so replayed or injected
commands are rejected. In this scenario the SCADA head-end runs in Azure,
behind a NAPQES gateway, and a matching gateway runs at the plant.

**Assumptions.** 2,000 controllers, each polled once per second. Requests
are 15 bytes or less (bucket 16) and responses 31 bytes or less (bucket 32).
The Azure gateway encrypts the requests and decrypts the responses.

| | Value |
|---|---|
| CPU needed | 1.84 vCPU at 70% load |
| VMs | 2 × F2als_v6 |
| RAM used by NAPQES | < 1 MB (about 20 KB per operation in flight) |
| Compute | **€186/month** (€73/month with 3-year reservation) |
| Egress (requests to the plant) | 47 Mbit/s, 15.4 TB/month, **€1,176/month** |
| Bandwidth at the plant | 88 Mbit/s upstream, 47 Mbit/s downstream (plaintext would need about 0.7 Mbit/s) |
| **Total** | **≈ €1,360/month** |

**What matters.**
- CPU is trivial: one F2als_v6 alone handles the load at about 65%.
- **The plant's WAN link is the real constraint.** NAPQES multiplies OT
  traffic by about 180×. Check the link capacity before deploying, especially
  on radio, satellite or leased-line links.
- To cut traffic, poll less often, or group several register reads into one
  frame below the next bucket boundary.
- Over a private link (VPN or ExpressRoute), traffic is billed under that
  link's own pricing instead of internet egress.

### 5.2 Command-and-control messaging with zero length leakage (defence, naval)

**Situation.** Even when messages are encrypted, an adversary can often
guess message types (short order, long report) from their size alone.
NAPQES with `Frame(256)` makes every message on the channel exactly the same
size, so the size reveals nothing. A command hub in Azure decrypts incoming
messages and encrypts outgoing ones. Session keys are set up with the hybrid
post-quantum key exchange (FrodoKEM + X25519).

**Assumptions.** 300 platforms, each exchanging one message every 5 seconds
in each direction, so 60 messages/s in and 60 out. Messages up to 255 bytes,
padded to 256. Keys rotated every hour.

| | Value |
|---|---|
| CPU needed | 0.74 vCPU (key rotation adds under 1 CPU-minute per day) |
| VMs | 2 × F2als_v6 |
| RAM used by NAPQES | < 2 MB |
| Size of each message on the wire | **41.3 KB**, whatever its content |
| Compute | **€186/month** (€73/month with 3-year reservation) |
| Egress | 20 Mbit/s, 6.5 TB/month, **€501/month** |
| **Total** | **≈ €690/month** |

**What matters.**
- 41 KB per message is acceptable on fibre or broadband satellite links. It is
  **not** acceptable on narrowband tactical links (HF, VLF, Iridium SBD).
  Check the link budget first.
- Choose the smallest frame `F` that holds your longest message.
  `Frame(1024)` would multiply every cost on this page by 4.

### 5.3 Telematics ingestion (insurance, fleet, IoT)

**Situation.** Vehicles or sensors encrypt their records with NAPQES before
transmission. The cloud only decrypts and authenticates them, which is the
cheap direction (decryption is about 3× cheaper than encryption).
Authentication blocks forged or replayed telemetry, the classic fraud vector
in usage-based insurance.

**Assumptions.** 1,000,000 vehicles × 90 records per day (about 1.5 hours of
driving). Each record is 255 bytes or less (bucket 256). The average is
1,040 records/s, and the system is sized for a 3× peak of 3,125 records/s.

| | Value |
|---|---|
| CPU needed | 10.3 vCPU at peak, 3.4 vCPU on average |
| VMs | 2 × F8als_v6 (or a scale set that grows with the peak) |
| RAM used by NAPQES | about 130 KB per decrypt in flight, < 50 MB total |
| Compute | **€744/month** (€290/month with 3-year reservation) |
| Ingress | free |
| Ciphertext received | 3.7 TB per day (the plaintext would be 23 GB) |
| **Total** | **≈ €744/month**, if records are decrypted and the ciphertext discarded |

**What matters.**
- **Do not archive the raw ciphertext.** Keeping 30 days of it in Hot storage
  would cost about €1,920/month, against €12 for the plaintext. Decrypt and
  verify on arrival, then store the records with your normal at-rest
  encryption.
- **Cellular data on the vehicle side:** about 112 MB per vehicle per month,
  against 0.7 MB for plaintext. That can be more than a typical IoT SIM plan
  includes. Fewer, larger records (still below a power of two) help.
- Records of 256 bytes instead of 255 would double both CPU and data. Apply
  the 2ⁿ − 1 rule from section 2.1.

### 5.4 Key wrapping and lawful escrow (VALE)

**Situation.** NAPQES protects small, very sensitive secrets: data
encryption keys, session keys, and escrowed keys that can only be recovered
by a threshold of independent institutions under a signed warrant (the VALE
demonstrator). These are 32-byte secrets in bucket 64, where NAPQES costs
the least.

**Assumptions.** 10 million keys wrapped and 10 million unwrapped per day.

| | Value |
|---|---|
| Time per operation | 1.55 ms to wrap, 0.36 ms to unwrap, per vCPU |
| CPU needed | 0.22 vCPU on average |
| VMs | Shares the 2 × F2als_v6 of another service, or a dedicated pair at €186/month |
| Size of a wrapped key | 10.6 KB |
| Storage of wrapped keys | 106 GB per day, i.e. **€55/month for each month of keys kept** (Hot) |

**What matters.** This is the most efficient use of NAPQES. The secret is
tiny, so the 160× expansion costs very little in absolute terms.

### 5.5 Bulk data and database backups: wrap the key, not the data

**Situation.** Can NAPQES encrypt a 1 TiB database backup directly? It can,
using the streaming format, but the numbers rule it out:

| | NAPQES streaming | ChaCha20-Poly1305 (measured on the same laptop, for comparison) |
|---|---:|---:|
| Speed per core | 0.06 MiB/s encrypt, 0.22 MiB/s decrypt | about 2,000–3,900 MiB/s |
| CPU to encrypt 1 TiB | ≈ 7,600 vCPU-hours (**€484**) | ≈ 0.2 vCPU-hours (≈ €0.01) |
| vCPUs needed to finish within 24 hours | ≈ 316 | < 1 |
| CPU to restore 1 TiB | ≈ 2,100 vCPU-hours (€132) | negligible |
| Size of the encrypted backup | **160 TiB** | 1 TiB |
| Storage of one backup | €1,650 (Cool) to €3,030 (Hot) per month | €10–19 per month |

In addition:
- The streaming format is an **experimental** build option
  (`experimental-stream`). It is outside the audited security claims.
- The one-shot streaming function that was measured holds the whole
  ciphertext in memory: about 250 MB of peak RAM for a 1 MiB input.

**Recommended pattern (envelope encryption).**
1. Generate a random 32-byte data key for each backup or object.
2. Encrypt the data with **ChaCha20-Poly1305** using that key, at about
   2 GiB/s per core.
3. Wrap the data key with NAPQES (section 5.4): 10.6 KB and 1.5 ms per
   backup.
4. Store the wrapped key next to the encrypted backup. Only the wrapped keys
   are sensitive in the long term, and they are protected by NAPQES.

The cost of protecting a 1 TiB backup this way is about the same as without
NAPQES. Note that ChaCha20-Poly1305 is not part of NAPQES, and this pattern
is an integration recommendation, outside the scope of the NAPQES security
audit.

### 5.6 Firmware and code at rest (edge devices)

**Situation.** The drone demonstrator encrypts proprietary flight-control
modules so that a flash dump reveals nothing. There is no cloud cost
involved, but expansion matters a great deal on embedded flash memory. A
64 KB module becomes **10.5 MB**. Decryption takes about 0.3 s per 64 KB
block on a desktop core, and much longer on a microcontroller. This only
works for small, high-value code sections on devices with ample storage.
For larger images, use the envelope pattern from section 5.5.

---

## 6. Summary

| Use case | Message size | VMs | Compute per month (PAYG / 3-year reservation) | Network or storage per month | Fit |
|---|---|---|---:|---:|---|
| OT/SCADA gateway, 2,000 controllers | 15–31 B | 2 × F2als_v6 | €186 / €73 | €1,176 egress | Good, if the plant WAN can carry about 90 Mbit/s |
| Command-and-control hub, 300 platforms, `Frame(256)` | ≤ 255 B | 2 × F2als_v6 | €186 / €73 | €501 egress | Good, on broadband links |
| Telematics, 1 M vehicles | ≤ 255 B | 2 × F8als_v6 | €744 / €290 | none (decrypt and discard) | Good, if the device data plan allows |
| Key wrapping / escrow, 10 M keys per day | 32 B | shared | < €186 | €55 storage per month of keys | **Ideal** |
| Bulk / backups, 1 TiB | stream | 316 vCPU for a 24-hour window | €484 per TiB | €1,650–3,030 per TiB-month | **Not suitable.** Use the envelope pattern |
| Firmware at rest | ≤ 64 KB | edge | — | 160× flash | Ideal for small modules or functions |

---

## 7. When to choose NAPQES

**Good fit:**
- Short messages (well under 1 KB) of high value.
- Traffic analysis is part of the threat model, i.e. message sizes must not
  reveal content (`Frame` profile).
- Authenticated commands and telemetry for legacy or OT systems.
- Wrapping and escrow of keys.
- Moderate message rates: up to thousands per second per server.

**Poor fit:**
- Files, backups, media, database pages, or any data above about 64 KB.
- Links with little bandwidth or costly data (narrowband radio, metered IoT
  SIMs) without first checking the 160–320× expansion.
- Very high-rate streams of large messages.

---

## 8. Sizing your own deployment

1. **Find the bucket** for each message type (section 2.1). Check whether
   trimming a message to 2ⁿ − 1 bytes moves it to a smaller bucket.
2. **CPU:**
   `vCPU = Σ (messages per second × time per operation) ÷ (0.65 × 0.70)`,
   using the times from section 3.2. Or divide your message rate by the
   per-vCPU figures in section 4.2, then divide by 0.7.
3. **RAM:** application baseline + (number of concurrent operations ×
   peak RAM from section 3.2). Even 16 concurrent encryptions of maximum size
   need only 1.2 GB, so a 2 GB-per-vCPU VM is always enough.
4. **Network:** `messages per second × (160 × bucket + 368)` bytes,
   for each direction. Price the outbound direction at Azure egress rates.
5. **Storage:** only if ciphertext is kept. Same formula, multiplied by
   the retention period.
6. **Validate** on the target VM size:

   ```bash
   cd rust
   cargo run --release --features experimental-stream --example capacity_bench
   python ../tools/napqes_azure_sizing.py   # recomputes every scenario in this document
   ```

   Replace the 0.65 planning factor with your measured figure, and update
   the price constants in the script to your region and negotiated rates.

---

## 9. Assumptions and limits

- **Azure performance is estimated, not measured.** All timings come from a
  laptop CPU (AMD Ryzen AI 7 350). The 0.65 factor for an Azure Falsv6 vCPU
  is based on the clock-speed and core-generation gap. Expect ±30%.
- **Laptop measurements vary by up to about 30%** between runs, because of
  clock boosting and temperature. The slower run is used throughout.
- **Prices are list prices** (France Central, 2026-11-26, excluding VAT).
  Enterprise agreements, other regions and private links (ExpressRoute) will
  change the egress figures in particular. Disks, IP addresses, load
  balancers, monitoring and support are not included.
- **The expansion figures are for the current v8 format** (160 bytes per
  padded character, as in SPEC.md and the v4 paper). Some older documents
  quote "8–20×", which applied to the retired v7 format and no longer holds.
- The **streaming format** (sections 5.5 and 5.6) is experimental and outside
  the audited claims. Block mode (sections 5.1 to 5.4) is the audited,
  normative format.
- ChaCha20-Poly1305 figures were measured through the Python `cryptography`
  package (OpenSSL) on the same machine. They are given for comparison only.
