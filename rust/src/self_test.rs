//! FIPS 140-3 power-on self-tests for the NAPQES Cryptographic Module.
//!
//! Call `run_power_on_self_tests()` before using the module in production.
//! It returns `Ok(())` only if all tests pass.  On any failure it returns
//! `Err(SelfTestError)` — the caller MUST NOT perform any cryptographic
//! operations after a self-test failure.
//!
//! Tests performed:
//!   KAT-0  HMAC-SHA256 CAST (IG 10.3.A): RFC 4231 test case 2 through the
//!          module's HMAC function (the validated provider in
//!          `fips_provider` builds). Covers SHA-256, which is used only
//!          inside HMAC.
//!   KAT-1  v7 encrypt: known plaintext → reference ciphertext (bit-exact).
//!   KAT-2  v7 decrypt: reference ciphertext → original plaintext.
//!   KAT-3  v7 tamper: flipped tag byte → authentication failure.
//!   KAT-4  v8 encrypt: W002 inputs → SHA-256 of the W002 reference
//!          ciphertext (bit-exact known answer, CVF-18).
//!   KAT-5  v8 decrypt round trip: same pipeline in reverse, exercises
//!          decrypt_core_v8's checked recovery and codepoint range check.
//!   KAT-6  v8 structural reject: a validly re-tagged ciphertext one real
//!          token short (R = 17) must pass the tag and be refused by
//!          decrypt_core_v8's post-authentication bucket check.
//!   KAT-7  v8 tamper: W002 ciphertext with a flipped tag byte must fail
//!          authentication.
//!   KAT-8  KEM: FrodoKEM-640 key derivation from a fixed shared secret
//!          (known answer, matches napqes_kem.py); FrodoKEM-640-SHAKE
//!          decapsulation of a liboqs-generated (sk, ct) pair,
//!          FrodoKEM-976-SHAKE and FrodoKEM-1344-SHAKE decapsulation of the
//!          official reference KAT vectors (LegacyShield key exchange), the RFC 7748
//!          X25519 vector and the hybrid combiner on fixed inputs (known
//!          answers, CVF-V5-5); plus a pairwise-consistency
//!          round trip for the FrodoKEM and hybrid FrodoKEM+X25519 KEMs.
//!   KAT-9..11 (only with `experimental-stream`, CVF-V5-18) v8 streaming:
//!          S002 encrypt known answer (SHA-256), decrypt, and rejection of
//!          a stream with its chunk frame removed.
//!   INT-1  Software build-provenance check — a self-declared build-metadata
//!          comparator, renamed from "integrity" per CVF-18. It skips unless
//!          NAPQES_ATTESTED_VERSION was set at build time.
//!   INT-2  Software integrity test (CVF-V5-5): HMAC-SHA256 over the
//!          executable under `INTEGRITY_KEY`, compared with
//!          `<executable>.hmac` (written by the `napqes_integrity` tool).
//!          Fails on mismatch; fails on a missing reference only with the
//!          `fips_integrity` feature.
//!
//! v7 KAT vectors are vector V002 of the live v7 corpus
//! (`tests/kat/v6_vectors.json`; the filename keeps its v6 label) under the
//! post-CVF1 fixed-width token encoding. v8 KAT constants are vector W002
//! of `tests/kat/v8_vectors.json`; KAT-4 compares against the SHA-256 of its
//! 2,928-byte ciphertext.
//!
//! Reference: NIST SP 800-140B §4.9.1 (power-on self-tests).

#![allow(deprecated)] // the KATs exercise the deprecated bare-slice v8 entry points by design (CVF-V5-29)

use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::fmt;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, MutexGuard};

// ─── POST state (CVF-47: FIPS self-test outcome latching) ────────────────────
//
// The auditor observed that `run_power_on_self_tests` returned a Result the
// caller could drop. A Result a caller can drop is not what FIPS 140-3
// §4.9.1 requires — a failed module must enter an error state that inhibits
// crypto. We latch the outcome into a process-global atomic and, behind the
// opt-in `fips_gate` cargo feature, every public v8 and v7 entry point, key
// generation and every KEM encapsulate/decapsulate call `require_post()`
// before doing any crypto work (CVF-V5-8). FAILED is sticky until restart.
//
// The feature is opt-in so that existing consumers see zero behaviour
// change; FIPS 140-3 deployments enable `--features fips_gate` and are
// then obliged to call `run_power_on_self_tests()` (successfully) before
// any crypto op.
const POST_NOT_RUN: u8 = 0;
const POST_RUNNING: u8 = 1;
const POST_PASSED: u8 = 2;
const POST_FAILED: u8 = 3;

static POST_STATE: AtomicU8 = AtomicU8::new(POST_NOT_RUN);

/// Held for the whole POST run; every POST_STATE transition happens under it.
static POST_LOCK: Mutex<()> = Mutex::new(());

thread_local! {
    /// True only on the thread currently executing `run_power_on_self_tests`.
    static IN_POST: Cell<bool> = Cell::new(false);
}

struct InPostFlag;

impl InPostFlag {
    fn set() -> Self {
        IN_POST.with(|f| f.set(true));
        InPostFlag
    }
}

impl Drop for InPostFlag {
    fn drop(&mut self) {
        IN_POST.with(|f| f.set(false));
    }
}

fn lock_post() -> MutexGuard<'static, ()> {
    POST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Gate decision: POST_RUNNING admits only the KATs on the POST thread itself.
fn admit(state: u8, in_post: bool) -> Result<(), SelfTestError> {
    match state {
        POST_PASSED => Ok(()),
        POST_RUNNING if in_post => Ok(()),
        _ => Err(SelfTestError::NotOperational),
    }
}

/// Enter the error state (CVF-V5-8 / CVF-V5-19). Called on a conditional
/// self-test failure such as the continuous RNG test. FAILED is sticky: no
/// later call to [`run_power_on_self_tests`] clears it, so the module stays
/// non-operational until the process restarts.
#[cfg_attr(not(any(test, feature = "legacy-v7", feature = "experimental-stream")), allow(dead_code))]
pub(crate) fn enter_error_state() {
    let _lock = lock_post();
    POST_STATE.store(POST_FAILED, Ordering::Release);
}

/// Test-only fault injection (CVF-V5-8). Compiled only with the
/// `fault_injection` feature, which refuses to build in release mode, so a
/// production binary cannot carry these hooks.
#[cfg(feature = "fault_injection")]
#[doc(hidden)]
pub mod fault_injection {
    use std::sync::atomic::{AtomicBool, Ordering};

    pub(crate) static FAIL_NEXT_POST: AtomicBool = AtomicBool::new(false);
    pub(crate) static CRNG_STUCK: AtomicBool = AtomicBool::new(false);

    /// Make the next `run_power_on_self_tests` fail as if a KAT had failed.
    pub fn fail_next_post() {
        FAIL_NEXT_POST.store(true, Ordering::Release);
    }

    /// Make the next CRNG continuous test report two identical draws.
    pub fn force_crng_stuck() {
        CRNG_STUCK.store(true, Ordering::Release);
    }
}

#[cfg(all(feature = "fault_injection", not(debug_assertions)))]
compile_error!("the `fault_injection` feature is test-only and must not be built in release mode");

/// Crate-visible gate (CVF-47). Returns `Ok(())` iff the power-on self-tests
/// have passed. A caller arriving while POST is running on another thread
/// blocks until it finishes, then sees the final outcome.
///
/// Called from every public v8 encrypt/decrypt entry point and every KEM
/// encapsulate/decapsulate function under `#[cfg(feature = "fips_gate")]`.
#[allow(dead_code)]
pub(crate) fn require_post() -> Result<(), SelfTestError> {
    if IN_POST.with(|f| f.get()) {
        return admit(POST_STATE.load(Ordering::Acquire), true);
    }
    ensure_post_for_unit_tests();
    if POST_STATE.load(Ordering::Acquire) == POST_RUNNING {
        let _guard = lock_post();
        return admit(POST_STATE.load(Ordering::Acquire), false);
    }
    admit(POST_STATE.load(Ordering::Acquire), false)
}

/// Unit tests share one process-global POST_STATE, so run POST on first use
/// instead of letting tests race to reset and re-run it.
#[cfg(test)]
fn ensure_post_for_unit_tests() {
    if POST_STATE.load(Ordering::Acquire) == POST_NOT_RUN {
        let _ = run_power_on_self_tests();
    }
}

#[cfg(not(test))]
#[allow(dead_code)]
fn ensure_post_for_unit_tests() {}

// ─── KAT constants ───────────────────────────────────────────────────────────

// KAT-0: RFC 4231 section 4.3 (test case 2), HMAC-SHA-256.
const KAT_HMAC_KEY: &[u8] = b"Jefe";
const KAT_HMAC_DATA: &[u8] = b"what do ya want for nothing?";
const KAT_HMAC_EXPECTED: [u8; 32] = [
    0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
    0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43,
];

const KAT_KEY: &[u64] = &[1_000_003, 1_000_033, 1_000_037, 1_000_039];
const KAT_NONCE: [u8; 16] = [
    0x9c, 0x6c, 0x0b, 0x92, 0x1a, 0x83, 0x84, 0x9c,
    0xdb, 0xf2, 0xfe, 0x7e, 0xfb, 0x74, 0x3f, 0xe9,
];
const KAT_MESSAGE: &str = "A";

// Reference ciphertext hex, v7 wire format (fixed-width tokens, CVF1 fix),
// regenerated under the unified domain-first HMAC derivation layout
// introduced by the CVF2 fix (see SPEC.md §3 and docs/napseq-eprint-v4.tex
// lem:domsep). Every derivation input changed shape (`d || N || ctx` instead
// of the previous mixed nonce-first/domain-first layouts), so this constant
// is not byte-compatible with any pre-CVF2 vector for the same key/nonce/message.
// Decoded once at test time; storing as hex avoids large byte literals.
const KAT_CIPHERTEXT_HEX: &str = concat!(
    "9c6c0b921a83849cdbf2fe7efb743fe9",
    "5efad555806a09d8b58011b313a2ab94",
    "1c5b12617b85734abbfcb2eaa4f3dfdc",
    "98e2b91011e1fccc7bfe2e0341e7cb27",
    "3ae8accaf44ad4ada405449698107797",
    "b350fc41b84f9a5ecf580896d17c7479",
    "913b3156469c3a26e3b0df3776826a0e",
    "26cae67e44c551ec8f242ff08dd2a359",
    "9454c647da23779bf0760ea0a394bf92",
    "767a4a48a993372acd0a8caf89216422",
    "4ba6b63afcba8052357528c429941b27",
    "158ba14e5f4667212dc37b43abb9736c",
    "3c5a179a51587ce04ac8436e50f5de86",
    "99505880b4c2f015e5c3447897c15dcc",
    "318d1515baf606b3efd46b83e88943bf",
    "f987cf74ba1545226b5574db799dc452",
    "7bbbbc0c8821f58387469c20ee704822",
    "d61aa6cecf91c47638b23d0f8f2f17c7",
    "8a947ef3702524566223bdcd5b44f242",
    "9b9a3cfe5877cc61a01296ebe7b1f074",
    "b1cf3eca6edb4df857250018f8f71a19",
    "2549c7be79f5b2807c8324010d9e6b91",
    "2933fec5e401f11e27bc67700ae21db2",
    "98f3b6f8cd8ee95406bf4a675254a85d",
    "d052402ae033166f123150eac92a4065",
    "e583d6e180bec7b2f2138308bdfbe004",
    "5ff77c510d79cddc1db1baa8d80194fb",
    "585ecb2ac6451e152fbc090a08a4220f",
    "554a46805ed9c2d069f37b03755528fe",
    "3954e1a6a09dcfb191037e0aa3062d45",
    "191b0c4f92e1e0f74486e0c357bd73fa",
    "56446fb255adea9a1f76dfa895a8ecc5",
    "922e171c92282ca16767e944790b5ec2",
    "d227077d4164c2afe97ab6ec5a42d1f7",
    "1203fa9edb9db2d3077b4e90e890a004",
    "fc59654e3b25e0ad2f6a8637fdf082f5",
    "d143e3679bcfa59c165323e4bc7b0461",
    "b05f5939722b1eeb2cce5f571f3c4b3e",
    "a80e772f7654a0517ed70f46809ff38b",
    "3a83820a45da1dc413dff0e911d87506",
    "f4607424c981dda769ec6f0110594076",
    "96bee5f7a8fb81f350ed8b7c2854a2ef",
    "a642ae1b69e5ccd10b8e030c53db135d",
    "dfe08fb4da670864d0b39142a5834e37",
    "56d2b77b49b28d65e3b0b86489ca1eab",
    "7bdfd6a46f2150758c3721a82877bf9a",
    "d3571b9eb0891fa6060fe6246f95a407",
    "e1732f6151525d68654e16044f8c0618",
    "c73a0b2bd24b8c2ec18469b6b2ecb3e9",
    "1bc9f67a9e6540fad234a3f9dbd6f26b",
    "b354013a5032f3a9752aedff7976f705",
    "11e75f6bff6be12641e7bce0f55bc2bf",
    "ae80809966cc6546540902e258012722",
    "3ccd4bf648b2d2a7175cd9bf20c92287",
    "34df862aa6938512335d775d5745f29a",
    "ed2c66556739620e21ace64ce25fc8b3",
    "02fbfa283f52b5f7a28be8f09fe0d2c5",
    "4995f40936c1e225c57e7f5307ceb515",
    "ce9e0a1de509ca8ee6a2ff43daa2d7e4",
    "4166a0edabfe3b9f30a35043e81ffe0c",
    "1ac982c4ee4ef6cab522c5039a4fe552",
    "f59a9bd90947ad03e1dbd81ec9dce4bf",
    "4b1b2d75eba581dbddae8c65d3ad5f83",
    "06101c8af95f38bb162a9917e155887d",
    "682ea3356ea92c4f146dee150f4083cc",
    "434d13e932d45291118655e870394a46",
    "3e7b4edfad360992590bf90376d17f0a",
    "132c012758df3b6993586665af49b8bc",
    "bfc638f9737a30b8b32a21f49d7792fc",
    "15efaf8bf8d43cd4a447e0197ce9b6a8",
    "11cc2b23f6fb9e0d96f9460388b0fd5b",
    "8e4d363e4ab1fb971afd317227e409d7",
    "65976a30d21d084ae24bbcac18b323d5",
    "c0de487749cd9349a5b9d9890a43f513",
    "49c42852c957c05cfbc4ad3c3fbae7f7",
    "19f5202806dcbcce3126d3a9b72eab85",
    "b862697b4b142886f3372f0e132e8baa",
    "92b04c5c684368933855782f6d30a6ed",
    "cff9abc7e0743106768c5501e9856625",
    "16e766ee9b75197b107a0316c76b1178",
    "8381fb6280bf4f5c3868dcbfc6b47c73",
    "cd974d8da8f191edd665f1780939a30d",
    "0741caca6c1f19ae9a0ef3eac468e065",
    "b2da0af065ec3bfeeb22545666db386a",
    "11bd16b738619675b79d1e866d2b251f",
    "ee98f26ccf14fc34e5bff529e84729ac",
    "ef479730ae3822f8cca7b5b44d845047",
    "570e32128eb4ac556a45a73293dfc4a1",
    "198895891187da92e1686e695c78b7b6",
    "945cc71ab37ee5c0915e69fccc61d917",
    "83a83c0b03214c71d9a0571c57137baf",
    "cc9725eafb1ad3d0128628ec13f27b89",
    "13cdfadf1292ab1b33ec2e92a32d2fa2",
    "53dee091c59a8f98c1c2703264c43a13",
    "58a991ae92360a0f32f559bb4ccf492c",
    "5cb22558af9f1db96695a3f7a2f51494",
    "d220a0cb176fb2019a6fe02b5b0c6c57",
    "f04a61d92cbc53d046357e4a07a76486",
    "85063c6694d04689c334ac4a093aa41f",
    "690ede11279069ac8a7007da2c8bf322",
    "d9b59c522e193edb8b77ada0ad84f6c6",
    "a9edca3658b363f62a423ab08a0719e3",
    "49508a1bc75b3287dc7c9d147c9a7f4f",
    "2523efb4d5f7636f5c850b7856157e24",
    "7823fc84cef0ab0afdc964c57360c541",
    "d04ee81cb911c5993e0e4ce2f5e070a0",
    "259a2b61ea9232d10031ac3b8313eddd",
    "5c54067e3c9e6f63aa40133ee912a4f7",
    "df1fda6473cbd0623797ec242d3100c1",
    "a5d00c1210d1db4669141ec0feff677c",
    "87bdce9ea0ce4757aefff862c861e707",
    "698878b6c18c705650079f87886a52c4",
    "2d135aaef44cc7944124a9d594c41183",
    "5ae7fe92deb23f7d7772abf21aa29610",
    "9ecc75fb2cc81d326432f430c1be1146",
    "ec968a30b7faaa975abdb18141ed4d61",
    "7f5a02446f5a7b2501f887927688dadb",
    "071f3ad59150e0e5467d9534bdc1ed45",
    "1385a199ddb82a79046fefbc8106537a",
    "7f7585761972fc520115be4efbc2073f",
    "2b4852a2709832bd069d83971b23d9d7",
    "fd382c87832c1dc3530bbd72c1e56110",
    "12803c405daecf403921b34487919f05",
    "702c03a2cd0971e334c0602b25c6adde",
    "fb43e8d2059c35bbbe7fc1485f2cf8ad",
    "020820b0475ef7b209a85949ad4c92c9",
    "01e6bce5df09f0bedd062d8ff4a0a17a",
    "eeaaa9db88a5c3444bae88469c18c629",
    "2d02872b61c87ce563f35050af3af839",
    "cc5a2cebcb0e3b0642279e3db21624f5",
    "86532119f77a1d75bee680dda245b076",
    "0cd2d48b34e848364e4de20411018c67",
    "983f1a26ce7e50047431bdbd4fd4f046",
    "0d1e36fa9a772e6efa052121beb33ec9",
    "09057cb15599dd554c421772018d7cb2",
    "0b0659dbcc0bb8a7caf842b7e5c24d21",
    "5129c58f7b50e798ad285f2269ddbd02",
    "5d93a169b577094366579e54e033468f",
    "c4c6436abad4cd5b2415dc92c1a86f8b",
    "091f332423362635e38856eec8dc6094",
    "644203047035cfd2d0b4dfd1bcefdc8d",
    "3661782b93ff4288da422eb9beaab449",
    "c574b43db670bac611cb4eb5fa423636",
    "03b16f5f6a3fb25798a29953d6012024",
    "adac6e91840706241566b2981204ae04",
    "6b9fe9dcc79851a501164a37ad82531e",
    "9d7956d17950f7a972a3aee8a1dd38a3",
    "3c66e03895ec5685d7d137705065b370",
    "797bcaa0f574c958ecb800fb5b32498b",
    "d8b0cf67e1e270d6a24484f94b1c52f3",
    "4bc78b17f13e247b5d3722243e3210a6",
    "cf4d0f4e5da420c17377f1067ccad293",
    "42995b76006b4b9b9b29045fc018b8e9",
    "fef87eeeb1b0886f2186a4ee365e3002",
    "87f5fb93049b6c49c96a3698292a2abd",
    "e7a90dd9b092e9f117b1059c11f08d04",
    "c1d157435062b331d69c4b973edc0548",
    "21403a1c27a36eef6700269c549a702e",
    "591d3ccac21d545291839e4881461584",
    "1efa13975fdf4765265f7dcb2762489d",
    "a8bccb7e75eb1f6317c451904a337a40",
    "e4b9683887a59d544b80fbd5f9f0e1ee",
    "add3237857ed78007c78ac75e58865a2",
    "681083ad52320ceb4508fa7fa6ef480a",
    "9ad1a3c010d5352d83c6384e192d2cc0",
    "cc74c0d788423fc59b73eadff1453825",
    "5ee49303ad207c7daa0fa62ef8f9ed99",
    "62dfec14148b57db4d10c019102ce704",
    "f2c3bf16f6f32aa1ef3f59e2ab2a9d6a",
    "ec690585c0ff97e0801c782a690ba0db",
    "824d9183929dc115afeb8f4b2ddcd1f6",
    "8b538f6b8a46fd8cfb8f6754d036e201",
    "2468a5f9e20d971a62336cf7105e608f",
    "557b22db71580884ce19b794cf6a2931",
    "afa4c1d4a44b75e73575b5ae2531183e",
    "17ec6bdfbafca2f0afebd0eae70a7084",
    "7b5128a046494204e689be3caf4e021a",
    "4ef742d5331fccaf6a1d71fe5e6fa98e",
    "069045c45c516ac5381e725da2d98c99",
    "6d5127f52b649463502abbc7d1929bf4",
    "746f73eae1d2e30b1eb3abd9473f4913",
    "0c1dde4819f0bf593cb277eab93c9273",
    "1549b5061cdce7305d9b40ab9336e971",
    "ef542517c1c3a33978d5caf6a84c548d",
    "bd9f1788b0b9502de1a26977a493d710",
    "682904f96107c1a3a1c7862d46d74c13",
    "000fe9d87806ebf3db3571d5bdeef3fb",
    "4a2006bac5c17c8d52d536672ec876a6",
    "0ad7516068fa8f0fac553bd58de02511",
    "fb7dce90ce55157d2b90e45af1c6f863",
    "e197dc5b71657cd7ff01c54937e47c6c",
    "0eefbaa4d078a111a30a1ff22924a5ed",
    "9aac86b1582a9a9fa21f5df3124b8128",
    "632e090345fd781ad7bc70c974109d58",
    "c50522e907c22af0f973adc594f40884",
    "62a147c2d201e8e67313c4a6a9e635b5",
    "30c4da1b70bbbf20d4df791b16184738",
    "67f660755a50e5e85d74d92b9b148320",
    "8419be99386c0df5b9333ae36117814e",
    "3c6a596d794f75163837e0d504bca33f",
    "378affe2addebc1104eba62450e69ad2",
    "7b995d808503a3355198fde6d0585aed",
    "fdc54ccc1d934ebe4ae53b6cdcfc1c34",
    "473cab56eb743fbff35a8d53aba0b787",
    "89f762e7d6ec0e1d2697a011d574796b",
    "d26651e4c148d3f1efaee0f2f77cad4c",
    "17cce257e53081fc365326b33da0637b",
    "55a41d170cf62c60fa053e946ebf899f",
    "c72f14bb18add030638413c3627aa9d8",
    "1428943152bdf658746abe4f0b3b7434",
    "a108363d4f734502e81d5818f83b3be3",
    "d129b3d8fcd829bd95efb8f1c438bf80",
    "b06e29b782c4fdc561a3bfe3b6779d2c",
    "49e6f6eda9ff856a5b2593887e8f405f",
    "b17f210cc3f00e26666af7b85846e90b",
    "428fecba2d313cd9ecc7566e12769b06",
    "0628d5eb906513fde9d3434c8d66d5f7",
    "559e92949a6ea4959b0b960ccc4662d9",
    "2747f0d4104db1f13441ac330e5de815",
    "b96bfae631ca92cd5495759bf0c84c8b",
    "cd704368c3c98156c7feb99a3a6f3d82",
    "3dc8c7b2416193a38fae3db310b3ac14",
    "b37b21eaa5343e1bcd658e4a36d4319b",
    "97036987170a9e57a28457369fb70939",
    "0ed463cdfc424bd6959fa733c172c7d6",
    "74132188349590caa2eb56843a495834",
    "49b426cb6620dd082cc7962b6217f8ea",
    "7f2b53df3d511f43b6e0c50ca6f88ca9",
    "39987461af96900e2fd811421968b8d9",
    "e3f5bf3978cb028729786451b977f0e2",
    "a58d9c5974ccbc601f1540f2bfef4de7",
    "53465545376d140b6be39fe329e5cf2d",
    "2fd853a412adc7edf92f88cad40cb88a",
    "3f536b0c1b307a2d2f91eb5a356024e4",
    "756710e556399b6b7396bb96073a730d",
    "87ffaf88cfc818eca48e646cb4a6a4f0",
    "35d7dad38fe2cb97dca7200781ef0ae8",
    "3480b4780df36c42eda24607e1a98b3e",
    "e8918ba21510b1434e5a3a8263343b83",
    "de2cc78339d0bf63a24f71b6c301bebd",
    "bd8618dd4d9da3fd7a6cf7d10d012636",
    "5a08ac30d121397f0dfacc9c0b3e9c5e",
    "c04570aec8cda7b4f2a72ffbd76f20ab",
    "a26b8c33e219b1cecbe918cf23abba75",
    "4359f45990c1de26613cc284006bc0a2",
    "6da70a73e0e371955f31132fe11ba8e1",
    "cfa4d69f8c55ef6f6d153a07d2fa0324",
    "7f9df08ec171f581adcee4120c28b663",
    "793fffc1d8915433aac0e002867ee4ee",
    "347aa0502a99f8e1e61307c3246e2715",
    "58e0a01cf54aec5b4c7e3c57c159b7fe",
    "6812b765e8fd01816e1dd49627caf807",
    "670e73c70955eaecb6e028513fb04647",
    "73d61f79546371ae0a70f94f748dd823",
    "9faaca8fec3c53ed1821d8dd284c174f",
    "3a73b85ba3692e15ae31dc26a4d39065",
    "0703b760c4fc3bc75aa89a31a5712149",
    "b226f93c70bf29eebf9519baa4cd0880",
    "d3ccfd0f0764eef1495ba9dcd44d2923",
    "b4316a6709d176a4ad7eb53ddb03d92b",
    "269598cb1e79e1cb2503d0859ad8c188",
    "30e62e05548c30e237dad461f706c5e1",
    "699a347a1921f04be2cb8dffe559ad5c",
    "d924706f13a29d115611a2d0372ce49f",
    "9331eb60f793de015272d5a7ab77bd79",
    "824a9a525c2a2cc5f4d2054c9c3593c5",
    "33ec2721c6abda6a574a9a503fa11a46",
    "96c69396292e350baaa8bd95b9d4c25e",
    "97d2009ec947b30be772314dba4d44c8",
    "1dc97049d7e0f60f9ca1e173555a2f34",
    "b1a14ca6c7b85e9bd426432474d24908",
    "f2f652e40a39d2e37cf0f4d31c86a5ed",
    "990716f6d7f40e8cff69c78341e0da23",
    "e8b515a6f7ce196ff65331d2ee307d65",
    "8c2e08c890dff18a3cb0187ad889bd52",
    "70386ec89175afcac4a0eb40295aa489",
    "077b0222d30257f0c127ab9ae290699d",
    "7a023dde4d9e13dba18e27902657712f",
    "e544b63ef566fe6e54b7bc02e1ceebca",
    "16076fe0245d3419107297afcf5d59d1",
    "4fd4687cc809f344668bbca822dfbe59",
    "e2c939092a38fa943591f3a3224b431f",
    "7998e74c49db04f0e6cb09448b0b0f7c",
    "31bc7c4be8f07a16741499fdd5bafb71",
    "aba04cc2f6c5b7e110350acb50c94778",
    "a6a8381b5aab8c59c99e921b9021c6a1",
    "6b9d5edbe9738322097c1f3f1f98f534",
    "ce525dbf89c89bae8a10dfdba13686f1",
    "5f17f6ec9ea3f49d0722c5c60e1db62c",
    "76a9688b27bd05bced20685312e68a74",
    "097a0aa4d6e12c626eb82f75a4de560c",
    "feb6fc9f02769b22397ac176f165f81b",
    "cbb53059bbfd8263ca5cb252e2b25e8c",
    "f57c3b966c96f379ff99ed654be61e71",
    "bbfb43045b60b963ecd08726b83d1ced",
    "cb85cd12c0a1a950da73fcecab8f2bc8",
    "e77cbdb380b82a9e77cbb749ee276b29",
    "5f6b9d2d38496dabad2ee00499d0298d",
    "cab91bea96276d63f8de53e2606ee070"
);

// ─── v8 KAT constants (CVF-18 fix) ───────────────────────────────────────────
//
// Vector W002 of `tests/kat/v8_vectors.json` (key, sk, message, empty AAD).
const KAT_V8_PRIMES: &[u64] = &[1_000_003, 1_000_033, 1_000_037, 1_000_039];
const KAT_V8_SK: [u8; crate::SK_SIZE] = [
    0x4e, 0x1b, 0x30, 0xf2, 0xd4, 0x07, 0xea, 0xce,
    0x36, 0xf8, 0x80, 0xa2, 0x34, 0x35, 0x18, 0xf2,
    0x9d, 0x71, 0xb4, 0x9b, 0xbf, 0x07, 0x6d, 0xd7,
    0x77, 0x44, 0x63, 0x4a, 0xc0, 0xd3, 0x8f, 0x57,
];
const KAT_V8_MESSAGE: &str = "A";

// KAT-9..11 constants (CVF-V5-18): vector S002 of tests/kat/v8_stream_vectors.json.
#[cfg(any(test, feature = "experimental-stream"))]
mod stream_kat {
    pub(super) const PRIMES: &[u64] = &[1_000_003, 1_000_033, 1_000_037, 1_000_039];
    pub(super) const SK: [u8; crate::SK_SIZE] = [
        0x3b, 0x49, 0xe3, 0x04, 0x32, 0x9a, 0x9d, 0x92, 0x6c, 0x29, 0x10, 0x78, 0xde, 0x46, 0xbd, 0x4d,
        0xce, 0x30, 0x86, 0xae, 0xe5, 0xac, 0xe7, 0xa6, 0x10, 0x8d, 0x55, 0x2b, 0xbb, 0x4e, 0x4b, 0xef,
    ];
    pub(super) const NONCE: [u8; crate::NONCE_SIZE] = [
        0x45, 0xa7, 0xf8, 0xfa, 0xcb, 0xc1, 0x09, 0x2d, 0x59, 0x97, 0x50, 0x2d, 0x05, 0x4a, 0x87, 0xc7,
    ];
    pub(super) const MESSAGE: &str = "A";
    pub(super) const FRAME: u32 = 8;
    pub(super) const EXPECTED_LEN: usize = 1381;
    pub(super) const EXPECTED_SHA256: [u8; 32] = [
        0xa4, 0xbd, 0x2e, 0xf9, 0x4b, 0xc4, 0xca, 0x24, 0xcd, 0xe4, 0x32, 0xc1, 0x86, 0x8e, 0xc9, 0x80,
        0x83, 0x15, 0xfb, 0xbd, 0xd1, 0xcb, 0xe5, 0x66, 0x73, 0xf5, 0xfc, 0x4b, 0x0f, 0xa2, 0x02, 0xb4,
    ];
}
const KAT_V8_AAD: &[u8] = b"";
/// Expected v8 ciphertext length for a one-codepoint message under the
/// default bucket profile: 16 (nonce) + 8 * R * (MAX_NOISE_RUN+1) + 32 (tag)
/// where R = B + 2 = 18 for B = 16. The self-test asserts this to catch a
/// regression that changes ciphertext size independent of the tag pipeline.
const KAT_V8_EXPECTED_LEN: usize = 2928;
/// SHA-256 of W002's `ciphertext_hex`.
const KAT_V8_EXPECTED_SHA256: [u8; 32] = [
    0xba, 0x1c, 0x3f, 0x66, 0x4c, 0x62, 0xe9, 0x34,
    0x56, 0x83, 0x32, 0x74, 0xb5, 0x5f, 0x70, 0x3e,
    0xa8, 0x26, 0xf1, 0x28, 0x24, 0xa3, 0x90, 0x88,
    0x5d, 0x8e, 0x7f, 0x1e, 0xb3, 0x99, 0x4c, 0xed,
];

// ─── KEM KAT constants (CVF-18 / CVF-47) ──────────────────────────────────────────
//
// CVF-V5-5: FrodoKEM-640-SHAKE decapsulation known answer. The (secret key,
// ciphertext) pair was generated by liboqs (an independent implementation,
// via napqes_kem.py); decapsulating it must yield the shared secret whose
// derived key is pinned below. File = sk (19,888 B) || ct (9,720 B).
const KAT_FRODO_DECAP: &[u8] = include_bytes!("kat/frodo640shake_decap_kat.bin");
const KAT_FRODO_EXPECTED_KEY: [u64; 13] = [
    6_572_143, 4_857_271, 8_179_679, 5_098_369, 14_365_319, 1_874_893, 6_359_407,
    2_426_551, 6_523_163, 5_443_849, 11_246_783, 1_721_441, 1_075_699,
];
// FrodoKEM-976-SHAKE and FrodoKEM-1344-SHAKE decapsulation known answers,
// used by the LegacyShield key exchange. Vector 0 (count = 0) of the official
// FrodoKEM reference KAT files (microsoft/PQCrypto-LWEKE at d7037cc, the
// last Round-3 revision before the 2023 salted variant):
// KAT/PQCkemKAT_31296_shake.rsp and KAT/PQCkemKAT_43088_shake.rsp.
// File = sk || ct; the expected value is the raw shared secret `ss`.
const KAT_FRODO976_DECAP: &[u8] = include_bytes!("kat/frodo976shake_decap_kat.bin");
const KAT_FRODO976_SS: [u8; 24] = [
    0xa9, 0x81, 0x65, 0x53, 0x9a, 0x4a, 0xad, 0x97, 0x90, 0x23, 0xd6, 0x7b, 0x43, 0x5d, 0x31, 0x6f,
    0x00, 0x7c, 0x86, 0xee, 0xaf, 0xdb, 0x63, 0xc7,
];
const KAT_FRODO1344_DECAP: &[u8] = include_bytes!("kat/frodo1344shake_decap_kat.bin");
const KAT_FRODO1344_SS: [u8; 32] = [
    0x6d, 0x69, 0xdf, 0x1a, 0x90, 0x96, 0x8e, 0xab, 0xad, 0xa6, 0x9c, 0xd3, 0x0e, 0xc6, 0x81, 0x3a,
    0x44, 0x06, 0x30, 0x9d, 0xac, 0x17, 0x44, 0x29, 0xa0, 0x12, 0x08, 0x52, 0xbf, 0x82, 0x64, 0x60,
];
// CVF-V5-5: X25519 known answer, RFC 7748 section 6.1.
const KAT_X25519_ALICE_SK: [u8; 32] = [
    0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
    0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
];
const KAT_X25519_BOB_PK: [u8; 32] = [
    0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4, 0x35, 0x37,
    0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f,
];
const KAT_X25519_SHARED: [u8; 32] = [
    0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1, 0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35, 0x0f, 0x25,
    0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33, 0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16, 0x17, 0x42,
];
// CVF-V5-5: hybrid combiner known answer (matches napqes_kem.py):
// derive_napqes_key_hybrid(0x00*16, 0x01..0x20, transcript("PK-PQ", "CT-PQ",
// "PK-EC-STATIC", "PK-EC-EPH")).
const KAT_HYBRID_TRANSCRIPT_HEX: &str = concat!(
    "763200000005504b2d50510000000543542d50510000000c",
    "504b2d45432d53544154494300000009504b2d45432d455048"
);
const KAT_HYBRID_EXPECTED_KEY: [u64; 13] = [
    2_992_559, 2_913_523, 2_740_301, 1_977_709, 5_330_359, 13_077_137, 6_210_319,
    11_896_091, 14_291_593, 8_698_397, 12_129_883, 1_604_143, 10_450_267,
];
//
// `napqes_kem._derive_napqes_key(bytes(range(16)))` from the Python reference.
const KAT_KEM_SHARED_SECRET: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];
const KAT_KEM_EXPECTED_KEY: [u64; 13] = [
    9_983_011, 10_152_529, 7_834_763, 10_632_887, 2_925_119, 10_279_739,
    14_182_411, 11_926_879, 5_090_131, 7_862_971, 11_050_261, 11_123_929,
    3_865_637,
];

// ─── Error type ──────────────────────────────────────────────────────────────

/// Errors returned by power-on self-tests.
#[derive(Debug, PartialEq, Eq)]
pub enum SelfTestError {
    /// `fips_provider` builds: the validated provider is not the one in use
    /// (for OpenSSL, the FIPS provider is not loaded or `fips=yes` is not the
    /// default property).
    ProviderNotFips(&'static str),
    /// KAT-0: HMAC-SHA256 output did not match RFC 4231 test case 2.
    KatHmacMismatch,
    /// KAT-1: v7 encrypt output did not match reference ciphertext.
    KatEncryptMismatch,
    /// KAT-2: v7 decrypt output did not match original plaintext.
    KatDecryptMismatch,
    /// KAT-3: v7 tampered ciphertext was not rejected.
    KatTamperNotRejected,
    /// KAT-4: v8 encrypt round-trip failed (CVF-18).
    KatV8EncryptFailed,
    /// KAT-5: v8 decrypt round-trip failed (CVF-18).
    KatV8DecryptFailed,
    /// KAT-6: v8 structural-reject KAT accepted a malformed ciphertext (CVF-18).
    KatV8StructuralAccept,
    /// KAT-7: v8 tampered ciphertext was not rejected (CVF-18).
    KatV8TamperNotRejected,
    /// KAT-8: KEM derivation or pairwise-consistency test failed (CVF-18).
    KatKemFailed,
    /// KAT-9..11: v8 streaming encrypt, decrypt or truncation-rejection
    /// known-answer test failed (CVF-V5-18; `experimental-stream` only).
    KatStreamFailed,
    /// INT-1: build-provenance mismatch. **Renamed from `IntegrityCheckFailed`
    /// per CVF-18.** This check compares `CARGO_PKG_VERSION` to an operator-
    /// supplied `NAPQES_ATTESTED_VERSION`; it is not a binary HMAC integrity
    /// check (full binary HMAC deferred to a `build.rs` follow-up).
    BuildProvenanceMismatch,
    /// INT-2: software integrity test failed — the module image does not
    /// match its `<executable>.hmac` reference value, the reference is
    /// unreadable, or (with `fips_integrity`) it is missing (CVF-V5-5).
    IntegrityCheckFailed,
    /// `fips_gate`: power-on self-tests have not passed (not run, running on
    /// another thread that is being waited on, or failed).
    NotOperational,
    /// Internal error (bad hex in constant, etc.).
    InternalError(&'static str),
}

impl fmt::Display for SelfTestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProviderNotFips(s)     => write!(f, "FIPS provider check FAIL: {}", s),
            Self::KatHmacMismatch        => write!(f, "KAT-0 FAIL: HMAC-SHA256 output mismatch"),
            Self::KatEncryptMismatch    => write!(f, "KAT-1 FAIL: v7 encrypt output mismatch"),
            Self::KatDecryptMismatch     => write!(f, "KAT-2 FAIL: v7 decrypt output mismatch"),
            Self::KatTamperNotRejected   => write!(f, "KAT-3 FAIL: v7 tampered ciphertext was not rejected"),
            Self::KatV8EncryptFailed     => write!(f, "KAT-4 FAIL: v8 encrypt round-trip failed"),
            Self::KatV8DecryptFailed     => write!(f, "KAT-5 FAIL: v8 decrypt round-trip failed"),
            Self::KatV8StructuralAccept  => write!(f, "KAT-6 FAIL: v8 structural-reject accepted malformed ciphertext"),
            Self::KatV8TamperNotRejected => write!(f, "KAT-7 FAIL: v8 tampered ciphertext was not rejected"),
            Self::KatKemFailed           => write!(f, "KAT-8 FAIL: KEM derivation or pairwise-consistency test failed"),
            Self::KatStreamFailed        => write!(f, "KAT-9..11 FAIL: v8 streaming known-answer test failed"),
            Self::BuildProvenanceMismatch => write!(f, "INT-1 FAIL: build-provenance check mismatch"),
            Self::IntegrityCheckFailed   => write!(f, "INT-2 FAIL: software integrity check failed"),
            Self::NotOperational         => write!(f, "module not operational: power-on self-tests have not passed"),
            Self::InternalError(s)       => write!(f, "SELF-TEST INTERNAL ERROR: {}", s),
        }
    }
}

// ─── Hex decoder (no external dep) ───────────────────────────────────────────

fn decode_hex(s: &str) -> Result<Vec<u8>, SelfTestError> {
    let s = s.replace(['\n', ' '], "");
    if s.len() % 2 != 0 {
        return Err(SelfTestError::InternalError("hex string has odd length"));
    }
    (0..s.len() / 2)
        .map(|i| {
            u8::from_str_radix(&s[2 * i..2 * i + 2], 16)
                .map_err(|_| SelfTestError::InternalError("invalid hex digit"))
        })
        .collect()
}

// ─── Self-test entry point ────────────────────────────────────────────────────

/// Run all power-on self-tests.  Returns `Ok(())` on success.
///
/// This function MUST be called by the Crypto Officer before any cryptographic
/// operations are performed in a production deployment.
///
/// **The error state is sticky (CVF-V5-8).** Once POST or a conditional
/// self-test has failed, this function returns
/// `Err(SelfTestError::NotOperational)` without re-running: the module can
/// only be returned to service by restarting the process.
pub fn run_power_on_self_tests() -> Result<(), SelfTestError> {
    // CVF-47: a panicking KAT leaves POST_RUNNING, which refuses all callers.
    let _lock = lock_post();
    if POST_STATE.load(Ordering::Acquire) == POST_FAILED {
        return Err(SelfTestError::NotOperational);
    }
    POST_STATE.store(POST_RUNNING, Ordering::Release);
    let _in_post = InPostFlag::set();
    let result = (|| -> Result<(), SelfTestError> {
        #[cfg(feature = "fault_injection")]
        if fault_injection::FAIL_NEXT_POST.swap(false, Ordering::AcqRel) {
            return Err(SelfTestError::InternalError("fault injected"));
        }
        #[cfg(feature = "fips_provider")]
        crate::fips_provider::environment_check().map_err(SelfTestError::ProviderNotFips)?;
        kat_hmac()?;
        kat_encrypt()?;
        kat_decrypt()?;
        kat_tamper_rejection()?;
        kat_v8_encrypt()?;
        kat_v8_decrypt()?;
        kat_v8_structural_reject()?;
        kat_v8_tamper_rejection()?;
        kat_kem()?;
        #[cfg(any(test, feature = "experimental-stream"))]
        kat_stream()?;
        build_provenance_check()?;
        software_integrity_check()?;
        Ok(())
    })();
    match &result {
        Ok(()) => POST_STATE.store(POST_PASSED, Ordering::Release),
        Err(_) => POST_STATE.store(POST_FAILED, Ordering::Release),
    }
    result
}

// ─── KAT-0: HMAC-SHA256 CAST ─────────────────────────────────────────────────

fn kat_hmac() -> Result<(), SelfTestError> {
    if crate::ct_eq_bytes(&crate::hmac_digest(KAT_HMAC_KEY, KAT_HMAC_DATA), &KAT_HMAC_EXPECTED) {
        Ok(())
    } else {
        Err(SelfTestError::KatHmacMismatch)
    }
}

// ─── KAT-1: encrypt ──────────────────────────────────────────────────────────

fn kat_encrypt() -> Result<(), SelfTestError> {
    let expected = decode_hex(KAT_CIPHERTEXT_HEX)?;
    let got = crate::encrypt_bytes_with_nonce(KAT_MESSAGE, KAT_KEY, KAT_NONCE, b"");
    if got == expected {
        Ok(())
    } else {
        Err(SelfTestError::KatEncryptMismatch)
    }
}

// ─── KAT-2: decrypt ──────────────────────────────────────────────────────────

fn kat_decrypt() -> Result<(), SelfTestError> {
    let ciphertext = decode_hex(KAT_CIPHERTEXT_HEX)?;
    match crate::decrypt_bytes(&ciphertext, KAT_KEY, b"") {
        Ok(pt) if pt == KAT_MESSAGE => Ok(()),
        Ok(_) => Err(SelfTestError::KatDecryptMismatch),
        Err(_) => Err(SelfTestError::KatDecryptMismatch),
    }
}

// ─── KAT-3: tamper rejection ─────────────────────────────────────────────────

fn kat_tamper_rejection() -> Result<(), SelfTestError> {
    let mut ciphertext = decode_hex(KAT_CIPHERTEXT_HEX)?;
    // Flip the last byte of the authentication tag.
    let last = ciphertext.len() - 1;
    ciphertext[last] ^= 0xFF;
    match crate::decrypt_bytes(&ciphertext, KAT_KEY, b"") {
        Err(_) => Ok(()),
        Ok(_) => Err(SelfTestError::KatTamperNotRejected),
    }
}

// ─── KAT-4: v8 encrypt known answer (CVF-18) ────────────────────────────────

fn kat_v8_encrypt() -> Result<(), SelfTestError> {
    let ct = crate::encrypt_bytes_v8(KAT_V8_MESSAGE, KAT_V8_PRIMES, &KAT_V8_SK, KAT_V8_AAD)
        .map_err(|_| SelfTestError::KatV8EncryptFailed)?;
    if ct.len() != KAT_V8_EXPECTED_LEN {
        return Err(SelfTestError::KatV8EncryptFailed);
    }
    let digest: [u8; 32] = Sha256::digest(&ct).into();
    if !crate::ct_eq_bytes(&digest, &KAT_V8_EXPECTED_SHA256) {
        return Err(SelfTestError::KatV8EncryptFailed);
    }
    Ok(())
}

// ─── KAT-5: v8 decrypt round trip (CVF-18) ──────────────────────────────────

fn kat_v8_decrypt() -> Result<(), SelfTestError> {
    let ct = crate::encrypt_bytes_v8(KAT_V8_MESSAGE, KAT_V8_PRIMES, &KAT_V8_SK, KAT_V8_AAD)
        .map_err(|_| SelfTestError::KatV8DecryptFailed)?;
    match crate::decrypt_bytes_v8(&ct, KAT_V8_PRIMES, &KAT_V8_SK, KAT_V8_AAD) {
        Ok(pt) if pt == KAT_V8_MESSAGE => Ok(()),
        _ => Err(SelfTestError::KatV8DecryptFailed),
    }
}

// ─── KAT-6: v8 structural-reject (CVF-18) ───────────────────────────────────
//
// Drops one real token's worth of tokens (R = 18 -> 17) and re-tags, so the
// tag verifies and only the post-authentication bucket check can refuse it.
fn kat_v8_structural_reject() -> Result<(), SelfTestError> {
    let ct = crate::encrypt_bytes_v8(KAT_V8_MESSAGE, KAT_V8_PRIMES, &KAT_V8_SK, KAT_V8_AAD)
        .map_err(|_| SelfTestError::KatV8StructuralAccept)?;
    let drop = crate::TOKEN_WIDTH * (crate::MAX_NOISE_RUN as usize + 1);
    let mut forged = ct[..ct.len() - crate::TAG_SIZE - drop].to_vec();
    let tag = crate::retag_block_v8(&forged, &KAT_V8_SK, KAT_V8_AAD);
    forged.extend_from_slice(&tag);
    match crate::decrypt_bytes_v8(&forged, KAT_V8_PRIMES, &KAT_V8_SK, KAT_V8_AAD) {
        Err(e) if e.contains("is not B + 2") => Ok(()),
        _ => Err(SelfTestError::KatV8StructuralAccept),
    }
}

// ─── KAT-7: v8 tamper rejection (CVF-18) ─────────────────────────────────────────

fn kat_v8_tamper_rejection() -> Result<(), SelfTestError> {
    let mut ct = crate::encrypt_bytes_v8(KAT_V8_MESSAGE, KAT_V8_PRIMES, &KAT_V8_SK, KAT_V8_AAD)
        .map_err(|_| SelfTestError::KatV8TamperNotRejected)?;
    let last = ct.len() - 1;
    ct[last] ^= 0xFF;
    match crate::decrypt_bytes_v8(&ct, KAT_V8_PRIMES, &KAT_V8_SK, KAT_V8_AAD) {
        Err(e) if e.contains("Authentication failed") => Ok(()),
        _ => Err(SelfTestError::KatV8TamperNotRejected),
    }
}

// ─── KAT-8: KEM derivation + pairwise consistency (CVF-18 / CVF-47) ────────────────

fn kat_kem() -> Result<(), SelfTestError> {
    use crate::kem;
    let fail = |_| SelfTestError::KatKemFailed;
    if kem::derive_napqes_key(&KAT_KEM_SHARED_SECRET) != KAT_KEM_EXPECTED_KEY {
        return Err(SelfTestError::KatKemFailed);
    }
    // CVF-V5-5: primitive known answers, not only pairwise consistency.
    let (sk_frodo, ct_frodo) = KAT_FRODO_DECAP.split_at(kem::FRODO_SECRET_KEY_SIZE);
    if kem::decapsulate(ct_frodo, sk_frodo).map_err(fail)? != KAT_FRODO_EXPECTED_KEY {
        return Err(SelfTestError::KatKemFailed);
    }
    for (suite, blob, ss) in [
        (kem::KemSuite::Frodo976Shake, KAT_FRODO976_DECAP, &KAT_FRODO976_SS[..]),
        (kem::KemSuite::Frodo1344Shake, KAT_FRODO1344_DECAP, &KAT_FRODO1344_SS[..]),
    ] {
        let (sk, ct) = blob.split_at(suite.secret_key_size());
        if suite.decapsulate(ct, sk).map_err(fail)? != ss {
            return Err(SelfTestError::KatKemFailed);
        }
    }
    let alice = x25519_dalek::StaticSecret::from(KAT_X25519_ALICE_SK);
    let shared = alice.diffie_hellman(&x25519_dalek::PublicKey::from(KAT_X25519_BOB_PK));
    if shared.as_bytes() != &KAT_X25519_SHARED {
        return Err(SelfTestError::KatKemFailed);
    }
    let transcript = decode_hex(KAT_HYBRID_TRANSCRIPT_HEX)?;
    let ss_ec: Vec<u8> = (1u8..=32).collect();
    if kem::derive_napqes_key_hybrid(&[0u8; 16], &ss_ec, &transcript).map_err(fail)?
        != KAT_HYBRID_EXPECTED_KEY
    {
        return Err(SelfTestError::KatKemFailed);
    }
    let (pk, sk) = kem::keygen();
    let (ct, key_a) = kem::encapsulate(&pk).map_err(fail)?;
    if kem::decapsulate(&ct, &sk).map_err(fail)? != key_a {
        return Err(SelfTestError::KatKemFailed);
    }
    let (pk, sk) = kem::keygen_hybrid();
    let (ct, key_a) = kem::encapsulate_hybrid(&pk).map_err(fail)?;
    if kem::decapsulate_hybrid(&ct, &sk).map_err(fail)? != key_a {
        return Err(SelfTestError::KatKemFailed);
    }
    Ok(())
}

// ─── KAT-9..11: v8 streaming (CVF-V5-18; experimental-stream only) ──────────
//
// KAT-9  encrypt: S002 inputs through the deterministic stream core must hash
//        to the S002 reference ciphertext (covers the 0x02 format subkey,
//        sub-nonces, filler, header binding and the masked sentinel).
// KAT-10 decrypt: that ciphertext must decrypt to the S002 message.
// KAT-11 truncation: dropping the only chunk frame (sentinel kept) must be
//        rejected by the sentinel's chunk-count binding.

#[cfg(any(test, feature = "experimental-stream"))]
fn kat_stream() -> Result<(), SelfTestError> {
    use stream_kat::*;
    let fail = SelfTestError::KatStreamFailed;
    let ct = crate::encrypt_stream_ae_v8_with_nonce(MESSAGE, PRIMES, &SK, &NONCE, b"", FRAME)
        .map_err(|_| SelfTestError::KatStreamFailed)?;
    let digest: [u8; 32] = Sha256::digest(&ct).into();
    if ct.len() != EXPECTED_LEN || digest != EXPECTED_SHA256 {
        return Err(fail);
    }
    if crate::decrypt_stream_ae_v8(&ct, PRIMES, &SK, b"").as_deref() != Ok(MESSAGE) {
        return Err(SelfTestError::KatStreamFailed);
    }
    let frame_len = 4 + FRAME as usize * 160 + crate::TAG_SIZE;
    let mut truncated = ct[..21].to_vec();
    truncated.extend_from_slice(&ct[21 + frame_len..]);
    if crate::decrypt_stream_ae_v8(&truncated, PRIMES, &SK, b"").is_ok() {
        return Err(SelfTestError::KatStreamFailed);
    }
    Ok(())
}

// ─── INT-1: build-provenance check (CVF-18, renamed from integrity_check) ───
//
// The auditor observed that comparing `CARGO_PKG_VERSION` to a hard-coded
// literal is not an integrity check — it is a self-declared version
// tautology that passes today because the two strings are edited together,
// and fails on the first version bump for a reason unrelated to integrity.
// A self-test that names a property it does not test is worse than an
// absent one, because an operator reads `Ok(())` as covering it.
//
// The fix has two parts (the binary integrity test itself is INT-2 below,
// CVF-V5-5):
//   1. Rename the surface: enum variant is now `BuildProvenanceMismatch`,
//      display text is "build-provenance check mismatch". No more
//      "integrity check" claim.
//   2. Compare against `option_env!("NAPQES_ATTESTED_VERSION")` if the
//      operator has set it, else skip the check. A version bump therefore
//      no longer bricks the module; strict binding is opt-in.

const BUILD_HASH: &str = env!("CARGO_PKG_VERSION");

fn build_provenance_check() -> Result<(), SelfTestError> {
    // If the operator has pinned an attested version at build time, enforce
    // strict equality. Otherwise (the default), succeed — this check is a
    // build-provenance signal, not an integrity check, and no operator
    // signal means no claim to verify against.
    match option_env!("NAPQES_ATTESTED_VERSION") {
        Some(attested) if attested == BUILD_HASH => Ok(()),
        Some(_) => Err(SelfTestError::BuildProvenanceMismatch),
        None => Ok(()),
    }
}

// ─── INT-2: software integrity (CVF-V5-5) ────────────────────────────────────
//
// HMAC-SHA256 over the executable file that contains the module, under a
// fixed, public integrity key (an integrity key need not be secret: the test
// detects modification, not forgery by a party who can also rewrite the
// reference value). A binary cannot contain its own digest at compile time,
// so the reference value is produced after linking by the `napqes_integrity`
// tool and stored next to the executable as `<executable>.hmac` (64 hex
// characters). At start-up INT-2 recomputes the HMAC and compares it in
// constant time.
//
// Missing reference file: with the `fips_integrity` feature (FIPS builds)
// INT-2 fails; without it INT-2 is skipped, and the Security Policy says so.

/// Public key of the module-integrity HMAC (CVF-V5-5).
pub const INTEGRITY_KEY: &[u8] = b"NAPQES module software integrity v1";

/// The INT-2 reference value for a module image.
pub fn integrity_tag(module_image: &[u8]) -> [u8; 32] {
    crate::hmac_digest(INTEGRITY_KEY, module_image)
}

/// Path of the reference-value file for `module`: `<module>.hmac`.
pub fn integrity_sidecar_path(module: &std::path::Path) -> std::path::PathBuf {
    let mut p = module.as_os_str().to_owned();
    p.push(".hmac");
    std::path::PathBuf::from(p)
}

/// `Ok(true)` if `module`'s sidecar exists and matches, `Ok(false)` if there
/// is no sidecar, `Err` on any mismatch or unreadable file.
fn verify_module_integrity(module: &std::path::Path) -> Result<bool, SelfTestError> {
    let reference = match std::fs::read_to_string(integrity_sidecar_path(module)) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(SelfTestError::IntegrityCheckFailed),
    };
    let expected = decode_hex(reference.trim()).map_err(|_| SelfTestError::IntegrityCheckFailed)?;
    let image = std::fs::read(module).map_err(|_| SelfTestError::IntegrityCheckFailed)?;
    if expected.len() == 32 && crate::ct_eq_bytes(&expected, &integrity_tag(&image)) {
        Ok(true)
    } else {
        Err(SelfTestError::IntegrityCheckFailed)
    }
}

fn software_integrity_check() -> Result<(), SelfTestError> {
    let exe = std::env::current_exe().map_err(|_| SelfTestError::IntegrityCheckFailed)?;
    match verify_module_integrity(&exe)? {
        true => Ok(()),
        false if cfg!(feature = "fips_integrity") => Err(SelfTestError::IntegrityCheckFailed),
        false => Ok(()),
    }
}

// ─── Unit tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_self_tests_pass() {
        run_power_on_self_tests().expect("power-on self-tests failed");
    }

    #[test]
    fn kat0_hmac_sha256_rfc4231() {
        kat_hmac().expect("KAT-0 failed");
    }

    #[test]
    fn kat1_encrypt_matches_reference() {
        kat_encrypt().expect("KAT-1 failed");
    }

    #[test]
    fn kat2_decrypt_matches_plaintext() {
        kat_decrypt().expect("KAT-2 failed");
    }

    #[test]
    fn kat3_tampered_ciphertext_rejected() {
        kat_tamper_rejection().expect("KAT-3 failed");
    }

    #[test]
    fn kat7_v8_tampered_ciphertext_rejected() {
        kat_v8_tamper_rejection().expect("KAT-7 failed");
    }

    #[test]
    fn kat8_kem_derivation_and_pairwise_consistency() {
        kat_kem().expect("KAT-8 failed");
    }

    /// CVF-18: the embedded constants must be corpus vectors V002 and W002,
    /// so the self-test and the corpus cannot drift apart silently.
    #[test]
    fn kat_constants_match_corpus() {
        use crate::kat_cross_check::{hex_decode, load_corpus};
        let as_key = |v: &serde_json::Value| -> Vec<u64> {
            v.as_array().unwrap().iter().map(|x| x.as_u64().unwrap()).collect()
        };

        let v7 = load_corpus("v6_vectors.json");
        let v002 = v7.iter().find(|v| v["id"] == "V002").expect("V002 missing");
        assert_eq!(hex_decode(v002["ciphertext_hex"].as_str().unwrap()), decode_hex(KAT_CIPHERTEXT_HEX).unwrap());
        assert_eq!(hex_decode(v002["nonce_hex"].as_str().unwrap()), KAT_NONCE.to_vec());
        assert_eq!(as_key(&v002["key"]), KAT_KEY);
        assert_eq!(v002["message"], KAT_MESSAGE);
        assert_eq!(v002["aad_hex"], "");

        let v8 = load_corpus("v8_vectors.json");
        let w002 = v8.iter().find(|v| v["id"] == "W002").expect("W002 missing");
        let ct = hex_decode(w002["ciphertext_hex"].as_str().unwrap());
        let digest: [u8; 32] = Sha256::digest(&ct).into();
        assert_eq!(ct.len(), KAT_V8_EXPECTED_LEN);
        assert_eq!(digest, KAT_V8_EXPECTED_SHA256);
        assert_eq!(hex_decode(w002["sk_hex"].as_str().unwrap()), KAT_V8_SK.to_vec());
        assert_eq!(as_key(&w002["key"]), KAT_V8_PRIMES);
        assert_eq!(w002["message"], KAT_V8_MESSAGE);
        assert_eq!(hex_decode(w002["aad_hex"].as_str().unwrap()), KAT_V8_AAD.to_vec());

        // CVF-V5-18: the streaming KAT constants are vector S002.
        let stream = load_corpus("v8_stream_vectors.json");
        let s002 = stream.iter().find(|v| v["id"] == "S002").expect("S002 missing");
        let ct = hex_decode(s002["ciphertext_hex"].as_str().unwrap());
        let digest: [u8; 32] = Sha256::digest(&ct).into();
        assert_eq!(ct.len(), stream_kat::EXPECTED_LEN);
        assert_eq!(digest, stream_kat::EXPECTED_SHA256);
        assert_eq!(hex_decode(s002["sk_hex"].as_str().unwrap()), stream_kat::SK.to_vec());
        assert_eq!(hex_decode(s002["nonce_hex"].as_str().unwrap()), stream_kat::NONCE.to_vec());
        let primes: Vec<u64> = s002["primes"].as_array().unwrap().iter().map(|x| x.as_u64().unwrap()).collect();
        assert_eq!(primes, stream_kat::PRIMES);
        assert_eq!(s002["message"], stream_kat::MESSAGE);
        assert_eq!(s002["frame_codepoints"], stream_kat::FRAME);
        assert_eq!(s002["aad_hex"], "");
    }

    #[test]
    fn kat9_11_stream() {
        kat_stream().expect("KAT-9..11 (v8 streaming) failed");
    }

    // CVF-V5-5: INT-2 accepts a matching reference value and rejects a
    // modified image, a malformed reference, and (only the caller decides)
    // reports a missing one. The previous `integrity_check_passes` could not
    // fail in a default build and was removed.
    #[test]
    fn int2_software_integrity_detects_modification() {
        let dir = std::env::temp_dir().join(format!("napqes_int2_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let module = dir.join("module.bin");
        let sidecar = integrity_sidecar_path(&module);
        std::fs::write(&module, b"module image v1").unwrap();
        assert_eq!(verify_module_integrity(&module), Ok(false), "no sidecar yet");

        let hex: String = integrity_tag(b"module image v1").iter().map(|b| format!("{:02x}", b)).collect();
        std::fs::write(&sidecar, format!("{}\n", hex)).unwrap();
        assert_eq!(verify_module_integrity(&module), Ok(true));

        std::fs::write(&module, b"module image v2").unwrap();
        assert_eq!(verify_module_integrity(&module), Err(SelfTestError::IntegrityCheckFailed));

        std::fs::write(&sidecar, "00").unwrap();
        assert_eq!(verify_module_integrity(&module), Err(SelfTestError::IntegrityCheckFailed));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // CVF-V5-5: the FrodoKEM KAT is a known answer — a one-byte change to the
    // pinned ciphertext changes the decapsulated key.
    #[test]
    fn kat8_frodo_decap_is_a_known_answer() {
        let (sk, ct) = KAT_FRODO_DECAP.split_at(crate::kem::FRODO_SECRET_KEY_SIZE);
        assert_eq!(ct.len(), crate::kem::FRODO_CIPHERTEXT_SIZE);
        assert_eq!(crate::kem::decapsulate(ct, sk).unwrap(), KAT_FRODO_EXPECTED_KEY);
        let mut bad = ct.to_vec();
        bad[0] ^= 1;
        assert_ne!(crate::kem::decapsulate(&bad, sk).unwrap(), KAT_FRODO_EXPECTED_KEY);
    }

    // The 976 and 1344 KATs are known answers too: one flipped ciphertext bit
    // changes the shared secret (FrodoKEM's implicit rejection).
    #[test]
    fn kat8_frodo_976_1344_decap_are_known_answers() {
        use crate::kem::KemSuite;
        for (suite, blob, ss) in [
            (KemSuite::Frodo976Shake, KAT_FRODO976_DECAP, &KAT_FRODO976_SS[..]),
            (KemSuite::Frodo1344Shake, KAT_FRODO1344_DECAP, &KAT_FRODO1344_SS[..]),
        ] {
            assert_eq!(blob.len(), suite.secret_key_size() + suite.ciphertext_size(), "{}", suite);
            let (sk, ct) = blob.split_at(suite.secret_key_size());
            assert_eq!(suite.decapsulate(ct, sk).unwrap(), ss, "{}", suite);
            let mut bad = ct.to_vec();
            bad[0] ^= 1;
            assert_ne!(suite.decapsulate(&bad, sk).unwrap(), ss, "{}", suite);
        }
    }

    #[test]
    fn kat4_v8_encrypt_roundtrip() {
        kat_v8_encrypt().expect("KAT-4 (v8 encrypt) failed");
    }

    #[test]
    fn kat5_v8_decrypt_roundtrip() {
        kat_v8_decrypt().expect("KAT-5 (v8 decrypt) failed");
    }

    #[test]
    fn kat6_v8_structural_reject() {
        kat_v8_structural_reject().expect("KAT-6 (v8 structural reject) failed");
    }

    // CVF-47: latch transitions to PASSED on success and stays there on rerun.
    #[test]
    fn cvf47_post_state_transitions_to_passed() {
        run_power_on_self_tests().expect("POST failed unexpectedly");
        run_power_on_self_tests().expect("POST failed unexpectedly on rerun");
        let _guard = lock_post();
        assert_eq!(POST_STATE.load(Ordering::Acquire), POST_PASSED);
    }

    // CVF-47: only PASSED admits other threads; RUNNING admits only the POST thread.
    #[test]
    fn cvf47_gate_decision_table() {
        assert_eq!(admit(POST_NOT_RUN, false), Err(SelfTestError::NotOperational));
        assert_eq!(admit(POST_NOT_RUN, true), Err(SelfTestError::NotOperational));
        assert_eq!(admit(POST_RUNNING, false), Err(SelfTestError::NotOperational));
        assert_eq!(admit(POST_RUNNING, true), Ok(()));
        assert_eq!(admit(POST_PASSED, false), Ok(()));
        assert_eq!(admit(POST_FAILED, false), Err(SelfTestError::NotOperational));
        assert_eq!(admit(POST_FAILED, true), Err(SelfTestError::NotOperational));
    }

    // KAT-6 must fail on the structural check, not the tag.
    #[test]
    fn kat6_forgery_passes_the_tag() {
        let ct = crate::encrypt_bytes_v8(KAT_V8_MESSAGE, KAT_V8_PRIMES, &KAT_V8_SK, KAT_V8_AAD).unwrap();
        let body = &ct[..ct.len() - crate::TAG_SIZE];
        assert_eq!(
            crate::retag_block_v8(body, &KAT_V8_SK, KAT_V8_AAD)[..],
            ct[ct.len() - crate::TAG_SIZE..]
        );
    }
}

// ─── FIPS gate integration tests (opt-in via --features fips_gate) ───────────

#[cfg(all(test, feature = "fips_gate"))]
mod fips_gate_tests {
    //! With the fips_gate feature enabled, every public v8 entry point must
    //! call `require_post()?` before doing any crypto. These tests exercise
    //! the gate end-to-end. Run with:
    //!   `cargo test --lib --features fips_gate fips_gate_tests`

    use super::*;

    #[test]
    fn v8_entry_admits_after_post() {
        run_power_on_self_tests().unwrap();
        let key = crate::NapqesKey::generate().unwrap();
        let ct = crate::encrypt_bytes_v8_key("hi", &key, b"").unwrap();
        assert_eq!(crate::decrypt_bytes_v8_key(&ct, &key, b"").unwrap(), "hi");
    }

    // A second thread must wait for an in-flight POST instead of being
    // admitted mid-run (the pre-fix behaviour) or spuriously refused.
    #[test]
    fn concurrent_callers_wait_for_post() {
        let key = std::sync::Arc::new(crate::NapqesKey::generate().unwrap());
        let workers: Vec<_> = (0..4)
            .map(|_| {
                let key = key.clone();
                std::thread::spawn(move || {
                    for _ in 0..8 {
                        crate::encrypt_bytes_v8_key("hi", &key, b"").unwrap();
                    }
                })
            })
            .collect();
        for _ in 0..4 {
            run_power_on_self_tests().unwrap();
        }
        for w in workers {
            w.join().unwrap();
        }
    }
}
