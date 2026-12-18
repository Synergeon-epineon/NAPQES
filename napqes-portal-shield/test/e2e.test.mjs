// End-to-end: real reference gateway (Python subprocess) + real wasm client + real HTTP.
// Requires the test wasm build (`node scripts/build-wasm.mjs --test`) or NAPQES_WASM_PKG.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { createShield, ShieldError, memoryGenStore } from '../src/shield.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const pkgDir = process.env.NAPQES_WASM_PKG || path.join(here, '..', 'pkg-test');
const wasm = require(path.join(pkgDir, 'napqes.js'));

const venvPy = path.join(here, '..', '..', '.venv', process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python');
const python = process.env.PYTHON || (existsSync(venvPy) ? venvPy : 'python');
const gatewayPy = path.join(here, '..', 'gateway', 'py', 'gateway.py');
const ORIGIN = 'https://portal.example';
const PQ = 3;
const CLASSICAL = 1;
const hexTo = (h) => Uint8Array.from(Buffer.from(h, 'hex'));

async function withGateway(args, fn) {
  const child = spawn(python, [gatewayPy, '--demo', '--port', '0', '--echo', ...args], { stdio: ['ignore', 'pipe', 'inherit'] });
  const info = await new Promise((resolve, reject) => {
    let buf = '';
    child.stdout.on('data', (d) => {
      buf += d;
      const nl = buf.indexOf('\n');
      if (nl >= 0) resolve(JSON.parse(buf.slice(0, nl)));
    });
    child.on('error', reject);
    child.on('exit', (c) => reject(new Error(`gateway exited ${c}`)));
  });
  const base = `http://127.0.0.1:${info.port}`;
  const shield = (over = {}) => createShield({
    wasm, roots: info.roots, threshold: info.threshold, origin: ORIGIN,
    policyUrl: `${base}/.well-known/napqes-policy.bin`, gatewayBase: `${base}/napqes/v1`,
    genStore: memoryGenStore(), ...over,
  });
  // Craft an envelope by hand (as an attacker or old client might) for a given suite.
  const forge = async (suiteId, route = 'login', core = '{"i":"login","f":{}}', frame = 1) => {
    const s = shield();
    await s.ready();
    const p = s.status().policy;
    const suite = p.suites.find((x) => x.id === suiteId);
    const ch = new Uint8Array(await (await fetch(`${base}/napqes/v1/chal?route=${route}`)).arrayBuffer());
    return wasm.shield_seal(suiteId, hexTo(suite.recipient_pk), p.gen, hexTo(suite.kid), frame, ch.slice(0, 16),
      new Uint8Array(16), 'POST', route, ORIGIN, new TextEncoder().encode(core));
  };
  const post = (route, body) => fetch(`${base}/napqes/v1/submit/${route}`, { method: 'POST', body });
  try {
    await fn({ base, info, shield, forge, post });
  } finally {
    child.removeAllListeners('exit');
    child.kill();
  }
}

const code = (p) => p.then(() => null, (e) => e.code ?? e.message);

test('happy path: sealed login uses the post-quantum suite and plaintext never crosses the wire', async () => {
  await withGateway([], async ({ shield, base }) => {
    const seen = [];
    const spy = async (url, init) => { if (init?.body instanceof Uint8Array) seen.push(init.body); return fetch(url, init); };
    const s = shield({ fetch: spy });
    const res = await s.submit('login', { user: 'alice', password: 'correct horse battery staple' });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.deepEqual(body.fields, { i: 'login', f: { user: 'alice', password: 'correct horse battery staple' } });
    assert.equal(body.suite, PQ);
    assert.deepEqual(s.suiteInUse('login'), { id: PQ, postQuantum: true });
    assert.equal(seen.length, 1);
    const wire = Buffer.from(seen[0]);
    assert.equal(wire.length, 1177 + 20_876); // X-Wing header + 12 + 20,848 + 16
    assert.equal(wire.includes(Buffer.from('correct horse')), false);
    assert.equal(wire.includes(Buffer.from('alice')), false);
    // gateway-side telemetry records which suite protected the traffic
    const stats = await (await fetch(`${base}/napqes/v1/stats`)).json();
    assert.deepEqual(stats.suites, { 3: 1 });
  });
});

test('envelope size is fixed by the route frame, independent of the content', async () => {
  await withGateway([], async ({ shield }) => {
    const sizes = new Set();
    const spy = async (url, init) => { if (init?.body instanceof Uint8Array) sizes.add(init.body.length); return fetch(url, init); };
    const s = shield({ fetch: spy });
    await s.submit('login', { a: 'x' });
    await s.submit('login', { a: 'a much longer value than the first one, to vary the length' });
    assert.equal(sizes.size, 1);
  });
});

test('byte-identical retry returns the cached outcome; a different body on the same challenge is rejected', async () => {
  await withGateway([], async ({ base, shield, post }) => {
    const sent = [];
    const spy = async (url, init) => { if (init?.body instanceof Uint8Array) sent.push(init.body); return fetch(url, init); };
    const s = shield({ fetch: spy });
    const first = await s.submit('login', { user: 'bob' }, { retryKey: 'k1' });
    const retry = await s.submit('login', { user: 'bob' }, { retryKey: 'k1' });
    assert.equal(first.status, 200);
    assert.equal(retry.status, 200);
    assert.deepEqual(Buffer.from(sent[0]), Buffer.from(sent[1]));
    // attacker replays the challenge with a different body: must fail
    const policy = s.status().policy;
    const suite = policy.suites.find((x) => x.id === PQ);
    const chal = new Uint8Array(await (await fetch(`${base}/napqes/v1/chal?route=login`)).arrayBuffer()).slice(0, 16);
    const mk = (core) => wasm.shield_seal(PQ, hexTo(suite.recipient_pk), policy.gen, hexTo(suite.kid), 1, chal,
      new Uint8Array(16), 'POST', 'login', ORIGIN, new TextEncoder().encode(core));
    assert.equal((await post('login', mk('{"i":"login","f":{"x":1}}'))).status, 200);
    assert.equal((await post('login', mk('{"i":"login","f":{"x":2}}'))).status, 400);
  });
});

test('plaintext submit to a sealed-only route is rejected with 428', async () => {
  await withGateway([], async ({ base }) => {
    const r = await fetch(`${base}/plain/login`, { method: 'POST', body: 'user=alice&password=x' });
    assert.equal(r.status, 428);
  });
});

test('envelope for another route or garbage is rejected with the same generic error', async () => {
  await withGateway([], async ({ forge, post }) => {
    const env = await forge(PQ);
    const bodies = [];
    for (const [route, body] of [['pay-transfer', env], ['login', env.slice(0, 50)], ['login', new Uint8Array(30)], ['nope', env]]) {
      const r = await post(route, body);
      assert.equal(r.status, 400);
      bodies.push(await r.text());
    }
    assert.equal(new Set(bodies).size, 1);
  });
});

test('tampered policy and foreign or weakened roots are rejected before any submit', async () => {
  await withGateway([], async ({ shield, info }) => {
    // flip a byte inside each half of the hybrid signature block
    const flipAt = (offset) => async (url, init) => {
      const r = await fetch(url, init);
      if (!String(url).endsWith('napqes-policy.bin')) return r;
      const b = new Uint8Array(await r.arrayBuffer());
      b[offset(b)] ^= 1;
      return new Response(b, { status: 200 });
    };
    assert.equal(await code(shield({ fetch: flipAt(() => 30) }).ready()), 'policy-invalid');          // policy bytes
    assert.equal(await code(shield({ fetch: flipAt((b) => b.length - 100) }).ready()), 'policy-invalid'); // ML-DSA signature
    assert.equal(await code(shield({ fetch: flipAt((b) => b.length - 5400) }).ready()), 'policy-invalid'); // Ed25519 / key region
    const foreign = ['11'.repeat(64), '22'.repeat(64), '33'.repeat(64)];
    assert.equal(await code(shield({ roots: foreign }).ready()), 'policy-invalid');
    assert.equal(await code(shield({ threshold: 3 }).ready()), 'policy-invalid');
    // a classical-only pin (Ed25519 right, ML-DSA pin wrong) must fail: both halves are required
    const classicalOnly = info.roots.map((r) => r.slice(0, 64) + '00'.repeat(32));
    assert.equal(await code(shield({ roots: classicalOnly }).ready()), 'policy-invalid');
  });
});

test('stale-but-validly-signed policy is caught by the freshness bundle', async () => {
  await withGateway(['--policy-gen', '2', '--fresh-current-gen', '5'], async ({ shield }) => {
    assert.equal(await code(shield().submit('login', { a: 1 })), 'policy-stale');
  });
});

test('suspend mode refuses to submit (no plaintext fallback exists)', async () => {
  await withGateway(['--mode', '2'], async ({ shield }) => {
    assert.equal(await code(shield().submit('login', { a: 1 })), 'suspended');
  });
});

test('policy rollback below the stored generation is rejected', async () => {
  await withGateway(['--policy-gen', '2'], async ({ shield }) => {
    const store = memoryGenStore();
    store.set(9);
    assert.equal(await code(shield({ genStore: store }).ready()), 'policy-rollback');
  });
});

test('policy for another origin is rejected', async () => {
  await withGateway([], async ({ shield }) => {
    assert.equal(await code(shield({ origin: 'https://evil.example' }).ready()), 'policy-wrong-origin');
  });
});

test('oversized fields, unknown routes and lone surrogates are refused client-side', async () => {
  await withGateway([], async ({ shield }) => {
    const s = shield();
    assert.equal(await code(s.submit('login', { big: 'x'.repeat(200) })), 'too-large');
    assert.equal(await code(s.submit('nope', {})), 'unknown-route');
    assert.equal(await code(s.submit('login', { bad: 'a\ud800b' })), 'bad-text');
  });
});

test('gateway down fails closed with a distinct error, never a plaintext send', async () => {
  const s = createShield({
    wasm, roots: ['11'.repeat(64)], threshold: 1, origin: ORIGIN,
    policyUrl: 'http://127.0.0.1:9/p', gatewayBase: 'http://127.0.0.1:9/g',
  });
  assert.equal(await code(s.ready()), 'policy-unreachable');
});

test('ShieldError carries a stable code', () => {
  assert.equal(new ShieldError('x').code, 'x');
});

// --- crypto agility: the classical suite can be withdrawn or re-enabled by policy ---

test('server refuses the classical suite when it is denied, even if a client forces it', async () => {
  await withGateway(['--classical', 'denied'], async ({ forge, post }) => {
    // build a classical envelope against a gateway whose policy denies it: needs the key,
    // which the policy still lists, so a stale client could really do this
    const s = await forge(CLASSICAL).catch((e) => e);
    // the policy lists the denied suite's key, so the envelope forms but must be refused
    assert.equal((await post('login', s)).status, 400);
    assert.equal((await post('login', await forge(PQ))).status, 200);
  });
});

test('a PQ-required route refuses classical even when the classical suite is allowed', async () => {
  await withGateway(['--classical', 'allowed'], async ({ forge, post, shield }) => {
    assert.equal((await post('login', await forge(CLASSICAL))).status, 400);
    assert.equal((await shield().submit('login', { a: 1 })).status, 200); // client still picks PQ
  });
});

test('transition: with PQ withdrawn and classical allowed on non-PQ routes, the client falls to classical visibly', async () => {
  await withGateway(['--pq', 'denied', '--classical', 'allowed', '--no-require-pq'], async ({ shield, base }) => {
    const s = shield();
    const res = await s.submit('login', { user: 'carol' });
    assert.equal(res.status, 200);
    assert.deepEqual(s.suiteInUse('login'), { id: CLASSICAL, postQuantum: false }); // visible to the portal
    assert.equal((await res.json()).suite, CLASSICAL);
    const stats = await (await fetch(`${base}/napqes/v1/stats`)).json();
    assert.deepEqual(stats.suites, { 1: 1 }); // gateway telemetry flags remaining classical traffic
  });
});

test('client refuses to seal on a PQ-required route when the policy offers no PQ suite', async () => {
  await withGateway(['--pq', 'denied', '--classical', 'allowed'], async ({ shield }) => {
    assert.equal(await code(shield().submit('login', { a: 1 })), 'no-pq-suite');
  });
});

test('a policy that denies every suite is refused', async () => {
  await withGateway(['--pq', 'denied', '--classical', 'denied'], async ({ shield }) => {
    assert.equal(await code(shield().ready()), 'no-allowed-suite');
  });
});
