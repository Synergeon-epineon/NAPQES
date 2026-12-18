"""Reference NAPQES portal-shield gateway (stdlib only).

For tests, demos and as an executable specification of the server pipeline
(spec section 8). NOT the production hot path: Python v8 is slow and this
process keeps its challenge state in memory. Production uses the Rust core
behind the TLS-terminating edge with a linearizable shared challenge store.

Run a self-contained demo (fresh keys, signed policy):

    python gateway.py --demo --port 8787

Endpoints (all under /napqes/v1 except the policy):
    GET  /.well-known/napqes-policy.bin   signed policy file
    GET  /napqes/v1/chal?route=<id>       chal(16) || freshness bundle(104)
    POST /napqes/v1/submit/<id>           application/napqes+envelope
    POST /plain/<id>                      plaintext: rejected with 428 on protected routes
"""
import argparse
import hashlib
import hmac
import json
import os
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import shield_ref as ref  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

CHAL_TTL = 120
DONE_TTL = 600
MAX_BODY = 1 << 19  # 512 KiB, above the largest (F=1024) envelope of ~165 KB
ENVELOPE_TYPE = "application/napqes+envelope"
ISSUED, PENDING, DONE = "issued", "pending", "done"


class ChalStore:
    """Atomic ISSUED -> PENDING -> DONE(response) state machine.

    In-memory and single-process here. Production needs a linearizable shared
    store (atomic GETDEL/Lua or SQL UPDATE ... RETURNING), not async replicas.
    """

    def __init__(self, mac_key: bytes):
        self.mac_key = mac_key
        self.lock = threading.Lock()
        self.items = {}

    def _mac(self, cid: bytes, exp: int, route: str) -> bytes:
        return hmac.new(self.mac_key, cid + struct.pack(">Q", exp) + route.encode(), hashlib.sha256).digest()[:8]

    def issue(self, route: str, now: float) -> bytes:
        cid = os.urandom(8)
        exp = int(now) + CHAL_TTL
        chal = cid + self._mac(cid, exp, route)
        with self.lock:
            self._gc(now)
            self.items[chal] = {"state": ISSUED, "exp": exp, "route": route}
        return chal

    def _gc(self, now):
        dead = [k for k, v in self.items.items() if v["exp"] + DONE_TTL < now]
        for k in dead:
            del self.items[k]

    def prefilter(self, chal: bytes, route: str, now: float) -> bool:
        """Cheap local MAC check before any store round trip or X25519 work."""
        with self.lock:
            it = self.items.get(chal)
        if it is None or it["route"] != route or it["exp"] < now:
            return False
        return hmac.compare_digest(chal[8:], self._mac(chal[:8], it["exp"], route))

    def consume(self, chal: bytes, route: str, body_hash: bytes, now: float):
        """Returns ("fresh", None) | ("replay-same", response) | ("reject", None)."""
        with self.lock:
            it = self.items.get(chal)
            if it is None or it["route"] != route:
                return "reject", None
            if it["state"] == DONE and it.get("body_hash") == body_hash:
                return "replay-same", it["response"]
            if it["state"] != ISSUED or it["exp"] < now:
                return "reject", None
            it["state"] = PENDING
            it["body_hash"] = body_hash
            return "fresh", None

    def finish(self, chal: bytes, response):
        with self.lock:
            it = self.items[chal]
            it["state"], it["response"] = DONE, response

    def fail(self, chal: bytes):
        with self.lock:
            it = self.items.get(chal)
            if it:
                it["state"] = DONE
                it["response"] = (400, {"error": "invalid"})


class Gateway:
    def __init__(self, *, origin, suites, gen, min_gen_floor, routes, policy_file,
                 freshness_key, fresh_current_gen=None, echo=False, upstream=None, mode=ref.MODE_ENFORCE,
                 static_dir=None):
        """suites: {suite_id: {"sk": bytes, "kid": bytes, "state": 0 denied | 1 allowed | 2 preferred}};
        routes: {route_id: (method, frame_id, flags)}."""
        self.origin, self.suites = origin, suites
        self.static_dir = static_dir
        self.gen, self.min_gen_floor, self.routes = gen, min_gen_floor, routes
        self.policy_file, self.freshness_key = policy_file, freshness_key
        self.fresh_current_gen = fresh_current_gen if fresh_current_gen is not None else gen
        self.echo, self.upstream, self.mode = echo, upstream, mode
        self.store = ChalStore(os.urandom(32))
        self.suite_counts = {}

    def chal_response(self, route: str, now: float) -> bytes:
        chal = self.store.issue(route, now)
        bundle = ref.sign_fresh(self.freshness_key, chal, self.fresh_current_gen, self.min_gen_floor,
                                int(now), int(now) + CHAL_TTL)
        return chal + bundle

    def submit(self, route: str, body: bytes, now: float):
        """Pipeline of spec section 8. Returns (status, json-able)."""
        generic = (400, {"error": "invalid"})
        if route not in self.routes:
            return generic
        method, frame_id, flags = self.routes[route]
        if len(body) > MAX_BODY:
            return 413, {"error": "too large"}
        try:
            h = ref.parse_header(body)                      # structural gate (length set, suite)
        except ref.OpenError:
            return generic
        # Server-side suite enforcement: a denied/unknown suite or key id is refused
        # no matter what the client chose, and a PQ-required route never accepts
        # the classical suite (so a downgrade cannot be forced by a stale client).
        s = self.suites.get(h["suite"])
        if (s is None or s["state"] == 0 or h["kid"] != s["kid"] or h["frame_id"] != frame_id
                or h["gen"] < self.min_gen_floor
                or (flags & ref.ROUTE_REQUIRE_PQ and h["suite"] != ref.SUITE_XWING)):
            return generic
        if not self.store.prefilter(h["chal"], route, now):  # MAC prefilter
            return generic
        body_hash = hashlib.sha256(body).digest()
        verdict, cached = self.store.consume(h["chal"], route, body_hash, now)
        if verdict == "replay-same":
            return cached                                   # byte-identical retry: cached outcome
        if verdict != "fresh":
            return generic
        try:
            _, core = ref.open_envelope(s["sk"], body, method, route, self.origin)
        except ref.OpenError:
            self.store.fail(h["chal"])
            return generic
        try:
            fields = json.loads(core.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            self.store.fail(h["chal"])
            return generic
        with self.store.lock:  # gateway-side telemetry (counts only, never payloads)
            self.suite_counts[h["suite"]] = self.suite_counts.get(h["suite"], 0) + 1
        resp = (200, {"ok": True})
        if self.upstream:
            resp = (200, self.upstream(route, fields))
        elif self.echo:
            resp = (200, {"ok": True, "fields": fields, "suite": h["suite"]})
        self.store.finish(h["chal"], resp)
        return resp


def make_handler(gw: Gateway):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):  # metadata-only logging is done by callers; keep quiet
            pass

        def _send(self, status, body: bytes, ctype="application/json"):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status, obj):
            ctype = "application/problem+json" if status >= 400 else "application/json"
            self._send(status, json.dumps(obj).encode(), ctype)

        def do_GET(self):
            u = urlparse(self.path)
            if u.path == "/.well-known/napqes-policy.bin":
                return self._send(200, gw.policy_file, "application/octet-stream")
            if u.path == "/napqes/v1/chal":
                route = parse_qs(u.query).get("route", [""])[0]
                if route not in gw.routes:
                    return self._json(400, {"error": "invalid"})
                return self._send(200, gw.chal_response(route, time.time()), "application/octet-stream")
            if u.path == "/napqes/v1/stats":  # gateway-side telemetry: suite usage counts only
                with gw.store.lock:
                    return self._json(200, {"suites": {str(k): v for k, v in gw.suite_counts.items()}})
            if gw.static_dir and u.path.startswith("/static/"):
                return self._static(u.path[len("/static/"):])
            self._json(404, {"error": "not found"})

        def _static(self, rel):
            """Demo-only static files, with a path-traversal guard."""
            root = os.path.realpath(gw.static_dir)
            full = os.path.realpath(os.path.join(root, rel))
            if os.path.commonpath([root, full]) != root or not os.path.isfile(full):
                return self._json(404, {"error": "not found"})
            ctype = {".js": "text/javascript", ".mjs": "text/javascript", ".wasm": "application/wasm",
                     ".html": "text/html; charset=utf-8", ".json": "application/json"}.get(
                os.path.splitext(full)[1], "application/octet-stream")
            with open(full, "rb") as f:
                data = f.read()
            if rel == "demo/index.html":  # demo only: inject the demo root keys
                data = data.replace(b"__ROOTS__", ",".join(gw.demo_roots).encode())
            self._send(200, data, ctype)

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                return self._json(413, {"error": "too large"})
            body = self.rfile.read(n)
            u = urlparse(self.path)
            if u.path.startswith("/napqes/v1/submit/"):
                status, obj = gw.submit(u.path.rsplit("/", 1)[1], body, time.time())
                return self._json(status, obj)
            if u.path.startswith("/plain/"):
                route = u.path.rsplit("/", 1)[1]
                if route in gw.routes and gw.mode == ref.MODE_ENFORCE:
                    # Sealed-only route: never process plaintext (428, not 426).
                    return self._json(428, {"error": "sealed submission required"})
                return self._json(200, {"ok": True, "observed_plaintext": route in gw.routes})
            self._json(404, {"error": "not found"})

    return H


def demo_gateway(args) -> Gateway:
    def key(seed):  # fixed seeds: DEMO ONLY, never use in production
        return Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)

    def dsa(seed):
        return bytes([seed]) * 32

    ed_roots = [(key(i), dsa(i)) for i in (1, 2, 3)]
    fresh_key = key(9)
    now = int(time.time())
    xw_seed, x_sk = bytes([0x44]) * 32, bytes([0x42]) * 32
    kid_pq, kid_cl = bytes([0xB3]) * 8, bytes([0xA1]) * 8
    cl_state = {"denied": 0, "allowed": 1}[args.classical]
    pq_state = {"denied": 0, "preferred": 2}[args.pq]
    suites = {
        ref.SUITE_XWING: {"sk": xw_seed, "kid": kid_pq, "state": pq_state},  # post-quantum hybrid
        ref.SUITE_X25519: {"sk": x_sk, "kid": kid_cl, "state": cl_state},  # classical, denied by default
    }
    flags = 0 if args.no_require_pq else ref.ROUTE_REQUIRE_PQ
    routes = {"login": ("POST", 1, flags), "pay-transfer": ("POST", 2, flags)}
    pb = ref.build_policy(
        gen=args.policy_gen, min_gen_floor=args.min_gen_floor, not_before=now - 60,
        not_after=now + args.policy_ttl, mode=args.mode,
        suites=[(ref.SUITE_XWING, pq_state, kid_pq, ref.xwing_public_key(xw_seed)),
                (ref.SUITE_X25519, cl_state, kid_cl, ref.public_key(x_sk))],
        routes=[(r, f, fl) for r, (_, f, fl) in routes.items()],
        origin=args.origin, freshness_pk=ref.raw_public(fresh_key))
    policy_file = ref.sign_policy(pb, [(0, *ed_roots[0]), (2, *ed_roots[2])])
    gw = Gateway(origin=args.origin, suites=suites, gen=args.policy_gen,
                 min_gen_floor=args.min_gen_floor, routes=routes, policy_file=policy_file,
                 freshness_key=fresh_key, fresh_current_gen=args.fresh_current_gen, echo=args.echo,
                 mode=args.mode, static_dir=args.static_dir)
    gw.demo_roots = [ref.root_entry(k, d).hex() for k, d in ed_roots]
    return gw


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--demo", action="store_true", help="generate demo keys and a signed policy")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--origin", default="https://portal.example")
    ap.add_argument("--policy-gen", type=int, default=2)
    ap.add_argument("--min-gen-floor", type=int, default=1)
    ap.add_argument("--fresh-current-gen", type=int, default=None)
    ap.add_argument("--policy-ttl", type=int, default=86400)
    ap.add_argument("--mode", type=int, default=ref.MODE_ENFORCE, choices=[0, 1, 2])
    ap.add_argument("--pq", choices=["preferred", "denied"], default="preferred",
                    help="state of the post-quantum X-Wing suite (use 'denied' only to test transitions)")
    ap.add_argument("--classical", choices=["denied", "allowed"], default="denied",
                    help="state of the classical (non-quantum-safe) suite; denied by default")
    ap.add_argument("--no-require-pq", action="store_true", help="do not flag routes as requiring a PQ suite")
    ap.add_argument("--echo", action="store_true", help="return decrypted fields (tests only)")
    ap.add_argument("--static-dir", default=None, help="serve this directory under /static (demo only)")
    args = ap.parse_args()
    if not args.demo:
        ap.error("only --demo is implemented in the reference gateway")
    gw = demo_gateway(args)
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(gw))
    print(json.dumps({"port": srv.server_address[1], "roots": gw.demo_roots, "threshold": 2,
                      "origin": args.origin}), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
