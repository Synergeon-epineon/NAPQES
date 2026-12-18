"""HNDL risk scoring (Mosca's inequality).

Mosca: if  x + y > z  the data is already at risk, where
  x = years the protected data must stay confidential (shelf life),
  y = years needed to migrate the system,
  z = years until a cryptographically relevant quantum computer (CRQC).

Scoring rules (0-100, then tiered):

* ``classically-broken``: 95.  Insecure today, whatever the quantum timeline.
* ``deprecated``: 75.  Disallowed / end-of-life; plan replacement now.
* ``shor-broken`` + confidentiality role (key establishment, public-key
  encryption, TLS/SSH key exchange): **HNDL applies**.  Traffic recorded
  today is decrypted once a CRQC exists, so the score rises with the Mosca
  margin ``x + y - z``: 50 + 5 * margin, clamped to [20, 95], never below P3.
* ``shor-broken`` + authentication role (signatures, certificates): no HNDL,
  since a signature cannot be forged retroactively.  The risk is forgery once
  a CRQC exists: base 40, +25 if the certificate is valid beyond the CRQC
  year, +15 for CA certificates (trust anchors live longest).
* ``grover-weakened``: 25, or 40 when x >= 20 years.
* ``unknown``: 45 (floor P2), needs a human to look.
* ``pq-adequate`` / ``informational``: 5.

Every score is multiplied by the exposure weight (internet 1.0, partner
0.9, unknown 0.85, internal 0.75).  Classically broken and deprecated
items are floored at P0 / P1 regardless of exposure.

Tiers: P0 >= 80 (act now), P1 >= 60 (< 12 months), P2 >= 40 (migration
plan), P3 >= 20 (monitor), OK below.

Context (JSON) assigns business meaning to locations:

    {"defaults": {"secrecy_years": 10, "migration_years": 3, "exposure": "unknown"},
     "rules": [{"match": "tls://*.bank.example:*", "exposure": "internet",
                "secrecy_years": 25, "data_class": "customer-financial"},
               {"match": "*/payments/*", "secrecy_years": 7}]}

``match`` is an fnmatch glob over the location string (forward slashes).
The first matching rule wins and is layered over ``defaults``.
"""

from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

from .model import CryptoAsset, Risk, ScanResult

EXPOSURE_WEIGHT = {"internet": 1.0, "partner": 0.9, "unknown": 0.85, "internal": 0.75}
HNDL_PRIMITIVES = {"key-agree", "kem", "pke"}
DEFAULT_CRQC_YEAR = 2035


@dataclass
class Context:
    secrecy_years: float = 10
    migration_years: float = 3
    exposure: str = "unknown"
    data_class: str = "unclassified"
    rules: list[dict] = field(default_factory=list)

    @classmethod
    def load(cls, path: str | None) -> Context:
        if not path:
            return cls()
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
        d = doc.get("defaults", {})
        return cls(secrecy_years=d.get("secrecy_years", 10), migration_years=d.get("migration_years", 3),
                   exposure=d.get("exposure", "unknown"), data_class=d.get("data_class", "unclassified"),
                   rules=doc.get("rules", []))

    def for_location(self, where: str) -> dict:
        ctx = {"secrecy_years": self.secrecy_years, "migration_years": self.migration_years,
               "exposure": self.exposure, "data_class": self.data_class}
        w = where.replace("\\", "/")
        for rule in self.rules:
            if fnmatch.fnmatch(w, rule["match"]):
                ctx.update({k: v for k, v in rule.items() if k != "match"})
                break
        return ctx


def tier(score: int) -> str:
    if score >= 80:
        return "P0"
    if score >= 60:
        return "P1"
    if score >= 40:
        return "P2"
    if score >= 20:
        return "P3"
    return "OK"


def is_hndl_role(asset: CryptoAsset) -> bool:
    if asset.asset_type == "protocol":
        return True
    if asset.asset_type == "certificate":
        return False
    if asset.asset_type == "key":
        # bare RSA / DH / X25519 keys may encrypt or agree keys: assume confidentiality role
        return asset.algorithm in ("RSA", "DH", "X25519", "X448", "ECDH")
    return asset.primitive in HNDL_PRIMITIVES


def _year(iso: str | None) -> int | None:
    if not iso:
        return None
    try:
        return datetime.fromisoformat(iso).year
    except ValueError:
        return None


def score_asset(asset: CryptoAsset, ctx: dict, crqc_year: int, today: date | None = None) -> Risk:
    today = today or date.today()
    status = asset.status
    if asset.asset_type == "protocol":
        status_q = asset.metadata.get("kex_status", status)
    else:
        status_q = status
    x, y = float(ctx["secrecy_years"]), float(ctx["migration_years"])
    z = crqc_year - today.year
    margin = x + y - z
    weight = EXPOSURE_WEIGHT.get(ctx.get("exposure", "unknown"), 0.85)
    hndl = False
    floor = 0

    if status == "classically-broken":
        base, floor = 95, 80
        reason = "Broken with classical computing today; replace regardless of quantum timeline."
    elif status == "deprecated":
        base, floor = 75, 60
        reason = "Deprecated / end-of-life; disallowed by current guidance."
        note = asset.metadata.get("note")
        if note:
            reason += f" {note}"
    elif status_q == "shor-broken" and is_hndl_role(asset):
        hndl = True
        base, floor = max(20, min(95, 50 + 5 * margin)), 20
        reason = (f"HNDL: confidentiality relies on a Shor-vulnerable algorithm. Mosca x+y-z = "
                  f"{x:g}+{y:g}-{z} = {margin:+g} years ({'already exposed' if margin > 0 else 'inside the window'}).")
    elif status == "shor-broken" or status_q == "shor-broken":
        base = 40
        reason = "Authentication only (no HNDL); signatures become forgeable once a CRQC exists."
        if asset.asset_type == "certificate":
            na = _year(asset.metadata.get("not_valid_after"))
            if na and na >= crqc_year:
                base += 25
                reason += f" Valid until {na}, beyond the assumed CRQC year {crqc_year}."
            if asset.metadata.get("is_ca"):
                base += 15
                reason += " CA certificate: trust anchors are the slowest to rotate."
    elif status == "grover-weakened":
        base = 40 if x >= 20 else 25
        reason = "Grover halves effective key strength; move to 256-bit symmetric keys."
    elif status == "unknown":
        base, floor = 45, 40
        reason = "Algorithm could not be determined automatically; needs review."
        if asset.metadata.get("encrypted"):
            reason = "Encrypted container or key; inspect with the owner to inventory its contents."
    else:
        base = 5
        reason = "Quantum-adequate or informational."

    # HNDL is a property of the role, independent of which rule set the score:
    # a deprecated static-RSA key exchange is still harvestable today.
    if not hndl and is_hndl_role(asset) and status_q in ("shor-broken", "deprecated", "classically-broken")             and (asset.asset_type != "algorithm" or asset.primitive in HNDL_PRIMITIVES):
        hndl = True
        reason += " Confidentiality role: traffic recorded today is exposed (HNDL)."
    score = round(max(base * weight, floor))
    return Risk(score=min(score, 100), tier=tier(score), hndl=hndl, reason=reason)


def assess(result: ScanResult, context: Context, crqc_year: int = DEFAULT_CRQC_YEAR,
           today: date | None = None) -> None:
    """Attach a Risk to every asset (worst location context wins).

    Hybrid rule: a Shor-vulnerable key agreement (e.g. X25519) seen in a file
    that also uses a PQ KEM is most likely the classical half of a hybrid.
    Those sightings are scored P3 ("verify the combiner"), not HNDL.  Only
    sightings without a co-located PQ KEM count toward HNDL exposure.
    """
    pq_files = {loc.where for a in result.assets
                if a.asset_type == "algorithm" and a.primitive == "kem" and a.status == "pq-adequate"
                for loc in a.locations}
    pq_names = sorted({a.name for a in result.assets
                       if a.asset_type == "algorithm" and a.primitive == "kem" and a.status == "pq-adequate"})
    for asset in result.assets:
        locs = asset.locations or []
        if (asset.asset_type == "algorithm" and asset.status == "shor-broken" and is_hndl_role(asset)
                and locs):
            hybrid = [loc for loc in locs if loc.where in pq_files]
            if hybrid:
                asset.metadata["hybrid_locations"] = [str(loc) for loc in hybrid]
            locs = [loc for loc in locs if loc.where not in pq_files]
            if not locs:
                asset.risk = Risk(25, "P3", False,
                                  f"Seen only next to a PQ KEM ({', '.join(pq_names[:3])}); likely the classical "
                                  "half of a hybrid key exchange. Verify both secrets feed the KDF.")
                ctx = context.for_location(asset.locations[0].where)
                asset.metadata["data_class"] = ctx.get("data_class")
                asset.metadata["exposure"] = ctx.get("exposure")
                continue
        ctxs = [context.for_location(loc.where) for loc in locs] or [context.for_location("")]
        risks = [score_asset(asset, c, crqc_year, today) for c in ctxs]
        best = max(risks, key=lambda r: r.score)
        worst_ctx = ctxs[risks.index(best)]
        asset.risk = best
        asset.metadata["data_class"] = worst_ctx.get("data_class")
        asset.metadata["exposure"] = worst_ctx.get("exposure")


TIER_ORDER = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, "OK": 4}


def ranked(result: ScanResult) -> list[CryptoAsset]:
    return sorted(result.assets, key=lambda a: (TIER_ORDER.get(a.risk.tier if a.risk else "OK", 4),
                                                -(a.risk.score if a.risk else 0), a.asset_type, a.name))
