// NAPQES portal shield: browser/Node client (see docs/NAPQES_PORTAL_SHIELD_SPEC.md).
//
// Seals a sensitive submission with NAPQES v8 (wasm) inside AES-256-GCM under a
// key exchanged by HPKE to the gateway's recipient key, under a signed policy.
// Threat model: protects against parties that terminate TLS before the
// gateway (CDN/WAF/log capture). It does NOT protect against XSS or a
// compromised origin: the page can read fields before sealing.

const te = new TextEncoder();
const hex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');
const unhex = (s) => Uint8Array.from(s.match(/../g) || [], (h) => parseInt(h, 16));
const FRAME_SIZES = [64, 128, 256, 1024];

// Suites this client implements. Only the hybrid X-Wing suite resists a
// future quantum attacker (harvest-now-decrypt-later); suite 1 is classical.
export const SUITE_X25519 = 1;
export const SUITE_XWING = 3;
const SUPPORTED = new Set([SUITE_X25519, SUITE_XWING]);
const POST_QUANTUM = new Set([SUITE_XWING]);
const ROUTE_REQUIRE_PQ = 1;

export class ShieldError extends Error {
  constructor(code, message) {
    super(message || code);
    this.name = 'ShieldError';
    this.code = code; // stable, non-sensitive: show with a support code
  }
}

/** In-memory generation store. Browsers should pass a localStorage-backed one. */
export function memoryGenStore() {
  let gen = 0;
  return { get: () => gen, set: (g) => { gen = g; } };
}

export function localStorageGenStore(key = 'napqes-shield-gen') {
  return {
    get: () => Number(globalThis.localStorage?.getItem(key) || 0),
    set: (g) => globalThis.localStorage?.setItem(key, String(g)),
  };
}

/**
 * @param {object} o
 * @param {object} o.wasm        initialised wasm module (shield_seal, shield_verify_policy, shield_verify_fresh)
 * @param {string[]} o.roots     baked-in root entries (hex, 64 bytes each: Ed25519 public key || SHA-256 of the
 *                               root's ML-DSA-65 key), from the SRI-pinned bundle
 * @param {number} o.threshold   number of distinct roots that must carry valid Ed25519 AND ML-DSA-65 signatures
 * @param {string} o.policyUrl
 * @param {string} o.gatewayBase e.g. "/napqes/v1"
 * @param {string} [o.origin]    defaults to location.origin; must equal the signed policy origin
 */
export function createShield(o) {
  const fetchImpl = o.fetch || globalThis.fetch.bind(globalThis);
  const now = o.now || (() => Date.now() / 1000);
  const genStore = o.genStore || memoryGenStore();
  const origin = o.origin || globalThis.location?.origin;
  const retryCache = new Map(); // retry key -> sealed envelope bytes
  let policy = null;
  let readyPromise = null;

  const rootsBytes = () => {
    const out = new Uint8Array(o.roots.length * 64);
    o.roots.forEach((r, i) => out.set(unhex(r), i * 64));
    return out;
  };

  /**
   * The signed policy picks the suite; the client never negotiates or falls
   * back. Preferred first. A route flagged require-PQ refuses classical suites.
   */
  function suiteFor(route) {
    const usable = policy.suites
      .filter((s) => s.state !== 'denied' && SUPPORTED.has(s.id))
      .sort((a, b) => (b.state === 'preferred') - (a.state === 'preferred'));
    const pqOnly = (route.flags & ROUTE_REQUIRE_PQ) !== 0;
    const pick = usable.find((s) => !pqOnly || POST_QUANTUM.has(s.id));
    if (!pick) throw new ShieldError(usable.length ? 'no-pq-suite' : 'no-allowed-suite');
    return pick;
  }

  async function loadPolicy() {
    let res;
    try {
      res = await fetchImpl(o.policyUrl, { cache: 'no-store' });
    } catch {
      throw new ShieldError('policy-unreachable');
    }
    if (!res.ok) throw new ShieldError('policy-unreachable');
    let p;
    try {
      p = JSON.parse(o.wasm.shield_verify_policy(new Uint8Array(await res.arrayBuffer()), rootsBytes(), o.threshold, now()));
    } catch {
      throw new ShieldError('policy-invalid'); // bad signature, expired, malformed
    }
    if (p.origin !== origin) throw new ShieldError('policy-wrong-origin');
    if (p.gen < genStore.get()) throw new ShieldError('policy-rollback');
    if (p.mode === 'suspend') throw new ShieldError('suspended');
    if (!p.suites.some((s) => s.state !== 'denied' && SUPPORTED.has(s.id))) {
      throw new ShieldError('no-allowed-suite');
    }
    genStore.set(p.gen);
    policy = p;
    return p;
  }

  function ready() {
    readyPromise ||= loadPolicy().catch((e) => { readyPromise = null; throw e; });
    return readyPromise;
  }

  // Lone surrogates would be silently replaced by U+FFFD somewhere downstream:
  // reject, never repair. JSON.stringify escapes them, so check the inputs.
  const LONE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;
  function assertWellFormed(v) {
    if (typeof v === 'string') {
      const bad = typeof v.isWellFormed === 'function' ? !v.isWellFormed() : LONE.test(v);
      if (bad) throw new ShieldError('bad-text');
    } else if (v && typeof v === 'object') {
      for (const [k, x] of Object.entries(v)) { assertWellFormed(k); assertWellFormed(x); }
    }
  }

  function encodeCore(intent, fields) {
    assertWellFormed(intent);
    assertWellFormed(fields);
    return te.encode(JSON.stringify({ i: intent, f: fields }));
  }

  async function fetchChal(route) {
    let res;
    try {
      res = await fetchImpl(`${o.gatewayBase}/chal?route=${encodeURIComponent(route)}`, { cache: 'no-store' });
    } catch {
      throw new ShieldError('gateway-unreachable');
    }
    if (!res.ok) throw new ShieldError('gateway-unreachable');
    const buf = new Uint8Array(await res.arrayBuffer());
    if (buf.length !== 16 + 104) throw new ShieldError('bad-challenge');
    const chal = buf.slice(0, 16);
    try {
      // Detects a stale-but-validly-signed policy in one round trip.
      o.wasm.shield_verify_fresh(buf.slice(16), unhex(policy.freshness_pk), chal, policy.gen, now(), 5);
    } catch {
      throw new ShieldError('policy-stale');
    }
    return chal;
  }

  /**
   * Seal and submit. Fields must fit in the route's frame (see policy).
   * With `retryKey`, a retry re-sends the cached envelope byte for byte and
   * never re-seals under the same challenge.
   * @returns {Promise<Response>}
   */
  async function submit(routeId, fields, { method = 'POST', intent = routeId, retryKey } = {}) {
    await ready();
    const route = policy.routes.find((r) => r.route_id === routeId);
    if (!route) throw new ShieldError('unknown-route');
    const frame = FRAME_SIZES[route.frame_id];
    const suite = suiteFor(route);
    const core = encodeCore(intent, fields);
    if (core.length >= frame) throw new ShieldError('too-large');

    let envelope = retryKey && retryCache.get(retryKey);
    if (!envelope) {
      const chal = await fetchChal(routeId);
      const intentId = crypto.getRandomValues(new Uint8Array(16));
      envelope = o.wasm.shield_seal(
        suite.id, unhex(suite.recipient_pk), policy.gen, unhex(suite.kid), route.frame_id, chal,
        intentId, method, routeId, origin, core,
      );
      if (retryKey) retryCache.set(retryKey, envelope);
    }
    try {
      return await fetchImpl(`${o.gatewayBase}/submit/${encodeURIComponent(routeId)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/napqes+envelope' },
        body: envelope,
        credentials: 'same-origin',
      });
    } catch {
      throw new ShieldError('gateway-unreachable');
    }
  }

  /**
   * Drop-in form protection: the form must have no plaintext action. JS sets
   * the target only by sealing, so there is no plaintext submit path.
   */
  function protectForm(form, routeId, onResult) {
    form.removeAttribute('action');
    form.setAttribute('method', 'dialog');
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fields = {};
      for (const [k, v] of new FormData(form)) {
        if (typeof v !== 'string') { onResult?.({ error: new ShieldError('files-unsupported') }); return; }
        fields[k] = v;
      }
      try {
        onResult?.({ response: await submit(routeId, fields) });
      } catch (error) {
        onResult?.({ error });
      }
    });
  }

  /** Which suite the signed policy selects for a route (after `ready()`). */
  function suiteInUse(routeId) {
    const route = policy?.routes.find((r) => r.route_id === routeId);
    if (!route) return null;
    const s = suiteFor(route);
    return { id: s.id, postQuantum: POST_QUANTUM.has(s.id) };
  }

  return { ready, submit, protectForm, suiteInUse, status: () => ({ policy, ready: !!policy }) };
}

export { hex, unhex };
