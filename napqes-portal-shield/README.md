# napqes-portal-shield

Drop-in browser sealing for an existing portal. A first-party script seals
sensitive form submissions with NAPQES v8 (WebAssembly) inside AES-256-GCM,
under a key exchanged to a gateway behind your TLS-terminating edge. A signed
policy chooses the cipher suite and recipient, so you can change or withdraw
them without redeploying the portal.

Pilot-stage. Read the threat model and status in
[`docs/NAPQES_PORTAL_SHIELD_SPEC.md`](../docs/NAPQES_PORTAL_SHIELD_SPEC.md)
before relying on it.

## Post-quantum status

| Part | Quantum-safe? |
|---|---|
| Key exchange, suite `0x0003` (default): HPKE with **X-Wing** = ML-KEM-768 + X25519 | **Yes** (hybrid: an attacker must break both) |
| Policy signatures: **Ed25519 + ML-DSA-65**, both required | **Yes** (hybrid) |
| Key exchange, suite `0x0001`: HPKE X25519 | **No.** Transitional only, **denied by default**; a route can forbid it |
| Freshness bundle (short-lived anti-rollback proof) | No (Ed25519 only; a forger can only replay an older, still hybrid-signed policy within its window) |
| TLS from the browser to your edge | Outside this module: deploy hybrid/PQ key exchange there |

NAPQES adds algorithm diversity, not post-quantum strength. The PQ primitives
come from pre-1.0 RustCrypto crates that are not independently audited.

**Protects against:** CDN, cloud WAF, load balancer and log capture that sees
traffic before the gateway. **Does not protect against:** XSS, a compromised
origin, malicious extensions, an actively malicious edge serving your HTML, or
loss of the policy-signing keys.

## Add it to a page

```html
<script type="module" src="/shield/loader.js" integrity="sha384-..." crossorigin
  data-napqes-policy="/.well-known/napqes-policy.bin"
  data-napqes-gateway="/napqes/v1"
  data-napqes-roots="<root-entry-hex>,<root-entry-hex>,<root-entry-hex>"
  data-napqes-threshold="2"></script>

<form data-napqes-route="login"> ... </form>   <!-- no action attribute -->
```

A root entry is 64 bytes (128 hex characters): the Ed25519 public key followed
by the SHA-256 of the root's ML-DSA-65 key. Serve `dist/` from your own origin,
pin the script with SRI, and set a strict nonce CSP with `wasm-unsafe-eval`.
Keep the roots in the pinned script tag, never in config the page can rewrite.
Fields must fit the route's frame (F=128 admits about 127 bytes of JSON); each
request is about 22 KB, the bundle about 409 KB (159 KB gzipped) and the signed
policy about 12 KB.

Agility from the signed policy: each suite has its own key and state
(`denied` / `allowed` / `preferred`); a route flagged require-PQ makes both the
client and the gateway refuse classical suites. `NapqesShield.suiteInUse(route)`
tells the page which suite protects a route, and the gateway counts traffic per
suite (`GET /napqes/v1/stats` in the reference gateway) so remaining classical
use is visible.

## Build and test

```powershell
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130   # must match rust/Cargo.lock
pip install -r requirements.txt                    # includes kyber-py, dilithium-py (test oracle only)

cd napqes-portal-shield
node scripts/build-wasm.mjs          # production bundle -> dist/
node scripts/build-wasm.mjs --test   # test bundle (test API on) -> pkg-test/
node --test test/wasm_vectors.test.cjs test/e2e.test.mjs

cd ..\rust;  cargo test --release --lib shield
cd ..;       .\.venv\Scripts\python.exe -m pytest tests/test_shield_vectors.py
```

Never ship the `--test` bundle: it exports deterministic-randomness and `open`
helpers. The wasm build relies on `rust/.cargo/config.toml` (a `getrandom`
backend for the PQ crates).

## Try the demo

```powershell
.\.venv\Scripts\python.exe napqes-portal-shield\gateway\py\gateway.py --demo --port 8787 `
  --origin http://127.0.0.1:8787 --echo --static-dir napqes-portal-shield
# open http://127.0.0.1:8787/static/demo/index.html
```

The demo gateway uses fixed test keys and pure-Python ML-KEM and v8. It is a
reference and test oracle, not a production gateway. Useful switches:
`--classical allowed` and `--no-require-pq` (transition), `--pq denied`
(withdraw the PQ suite), `--mode 2` (suspend).

## Layout

| Path | What |
|---|---|
| `src/shield.js`, `src/loader.js` | client API and script-tag loader |
| `gateway/py/shield_ref.py` | independent Python implementation (test oracle) |
| `gateway/py/gateway.py` | reference gateway (suite enforcement, challenge state machine, 428 on plaintext) |
| `tools/gen_policy_vectors.py` | regenerates `tests/kat/shield_policy_vectors.json` (test keys) |
| `../rust/src/shield/`, `../rust/src/wasm.rs` | HPKE (X25519 and X-Wing), key schedule, envelope, hybrid policy verification; wasm exports |
| `../rust/examples/gen_shield_vectors.rs` | regenerates `tests/kat/shield_vectors.json` |
| `../tests/kat/xwing_vectors.json` | official X-Wing draft test vectors |
