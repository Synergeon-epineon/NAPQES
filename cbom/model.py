"""Inventory data model.

Algorithms are deduplicated by (name, param): every place an algorithm was
seen becomes one ``Location`` on a single asset.  Certificates, keys,
protocol endpoints and libraries stay one asset each, and point at their
algorithms through ``related`` bom-refs.

Security rule: assets never hold private-key material.  Keys are identified
by a SHA-256 fingerprint of the *public* key only.
"""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field

from . import catalog

ASSET_TYPES = ("algorithm", "certificate", "key", "protocol", "library")


@dataclass
class Location:
    where: str  # file path, or tls://host:port / ssh://host:port
    line: int | None = None
    evidence: str | None = None  # short snippet / reason, never key material

    def __str__(self) -> str:
        return f"{self.where}:{self.line}" if self.line else self.where


@dataclass
class Risk:
    score: int
    tier: str  # P0 | P1 | P2 | P3 | OK
    hndl: bool
    reason: str


@dataclass
class Migration:
    target: str
    product: str
    rationale: str
    caveat: str = ""


@dataclass
class CryptoAsset:
    asset_type: str
    name: str
    scanner: str
    primitive: str = "unknown"
    status: str = "unknown"
    algorithm: str | None = None
    param: str | None = None
    nist_level: int | None = None
    oid: str | None = None
    fingerprint: str | None = None
    confidence: str = "high"
    locations: list[Location] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
    related: list[str] = field(default_factory=list)
    risk: Risk | None = None
    migration: Migration | None = None
    bom_ref: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _ref(*parts: str | None) -> str:
    raw = "|".join(p or "" for p in parts)
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


@dataclass
class ScanResult:
    assets: list[CryptoAsset] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    scanned_files: int = 0
    scanned_targets: int = 0
    _index: dict = field(default_factory=dict, repr=False)
    _refs: set = field(default_factory=set, repr=False)

    # ── algorithms ───────────────────────────────────────────────────────
    def add_algorithm(self, raw: str, location: Location, scanner: str,
                      param: str | None = None, confidence: str = "high",
                      resolved: catalog.Resolved | None = None,
                      primitive: str | None = None) -> str | None:
        """Record one sighting of an algorithm; returns its bom-ref (or None if unknown).

        ``primitive`` overrides the catalog role when the context is known, e.g.
        RSA inside a certificate is a *signature* key, not public-key encryption.
        Different roles stay separate assets because they score differently
        (HNDL vs forgery).
        """
        res = resolved or catalog.lookup(raw, param)
        if res is None:
            return None
        prim = primitive or res.info.primitive
        role_suffix = "" if prim == res.info.primitive else prim
        key = ("algorithm", res.name, res.param, role_suffix)
        asset = self._index.get(key)
        if asset is None:
            name = _display(res.name, res.param) + (f" [{role_suffix}]" if role_suffix else "")
            asset = CryptoAsset(
                asset_type="algorithm", name=name, scanner=scanner,
                primitive=prim, status=res.status, algorithm=res.name,
                param=res.param, nist_level=res.info.nist_level,
                oid=res.info.oids[0] if res.info.oids else None, confidence=confidence,
                bom_ref=f"crypto/algorithm/{_ref(res.name, res.param, role_suffix or None)}",
            )
            if res.info.note:
                asset.metadata["note"] = res.info.note
            self._index[key] = asset
            self.assets.append(asset)
        else:
            if _CONF[confidence] > _CONF[asset.confidence]:
                asset.confidence = confidence
            if scanner not in asset.scanner.split(","):
                asset.scanner += f",{scanner}"
        if not any(str(loc) == str(location) for loc in asset.locations):
            asset.locations.append(location)
        return asset.bom_ref

    # ── everything else ──────────────────────────────────────────────────
    def add(self, asset: CryptoAsset, dedupe_key: str | None = None) -> CryptoAsset:
        """Add a certificate / key / protocol / library asset.

        ``dedupe_key`` (e.g. a fingerprint) merges repeated sightings into one
        asset with several locations.
        """
        if dedupe_key:
            key = (asset.asset_type, dedupe_key)
            existing = self._index.get(key)
            if existing:
                for loc in asset.locations:
                    if not any(str(x) == str(loc) for x in existing.locations):
                        existing.locations.append(loc)
                return existing
            self._index[key] = asset
        if not asset.bom_ref:
            anchor = dedupe_key or (str(asset.locations[0]) if asset.locations else "")
            base = f"crypto/{asset.asset_type}/{_ref(asset.asset_type, asset.name, anchor)}"
            ref, n = base, 1
            while ref in self._refs:
                n += 1
                ref = f"{base}-{n}"
            asset.bom_ref = ref
        self._refs.add(asset.bom_ref)
        self.assets.append(asset)
        return asset

    def by_ref(self, ref: str) -> CryptoAsset | None:
        for a in self.assets:
            if a.bom_ref == ref:
                return a
        return None


_CONF = {"low": 0, "medium": 1, "high": 2}


def _display(name: str, param: str | None) -> str:
    if param and param not in name:
        return f"{name} ({param})" if not param.isdigit() else f"{name}-{param}"
    return name


def public_key_fingerprint(spki_der: bytes) -> str:
    return "sha256:" + hashlib.sha256(spki_der).hexdigest()
