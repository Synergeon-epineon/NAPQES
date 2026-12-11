"""CycloneDX 1.6 CBOM emitter and reader.

Algorithms, certificates, keys and protocols become ``cryptographic-asset``
components with ``cryptoProperties``.  Libraries become ``library``
components with a purl.  Every sighting is an ``evidence.occurrences`` entry.
``dependencies`` link certificates and protocols to their algorithms
(``dependsOn``) and libraries to the algorithms they implement (``provides``).

Risk, migration and scanner details travel as ``napqes:*`` properties, so a
saved CBOM can be reloaded by ``report`` and ``serve`` without rescanning.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime

from . import TOOL_NAME, __version__
from .model import CryptoAsset, Location, Migration, Risk, ScanResult

SPEC_VERSION = "1.6"
_CLASSICAL_BITS = {"AES-128": 128, "AES-192": 192, "AES-256": 256, "ChaCha20-Poly1305": 256,
                   "3DES": 112, "DES": 56, "SHA-1": 63, "MD5": 18}
_RSA_BITS = {1024: 80, 2048: 112, 3072: 128, 4096: 152, 7680: 192, 15360: 256}
_CURVE_BITS = {"P-256": 128, "P-384": 192, "P-521": 256, "P-224": 112, "P-192": 96}


def _classical_level(a: CryptoAsset) -> int | None:
    if a.algorithm in _CLASSICAL_BITS:
        return _CLASSICAL_BITS[a.algorithm]
    if a.algorithm in ("RSA", "DH", "DSA") and a.param and a.param.isdigit():
        bits = int(a.param)
        return max((v for k, v in _RSA_BITS.items() if k <= bits), default=0)
    if a.algorithm in ("ECDSA", "ECDH") and a.param in _CURVE_BITS:
        return _CURVE_BITS[a.param]
    if a.algorithm in ("Ed25519", "X25519"):
        return 128
    return None


def _occurrences(a: CryptoAsset) -> list[dict]:
    out = []
    for loc in a.locations:
        o = {"location": loc.where}
        if loc.line:
            o["line"] = loc.line
        if loc.evidence:
            o["additionalContext"] = loc.evidence
        out.append(o)
    return out


def _props(a: CryptoAsset) -> list[dict]:
    p = [("napqes:asset_type", a.asset_type), ("napqes:status", a.status),
         ("napqes:scanner", a.scanner), ("napqes:confidence", a.confidence)]
    if a.algorithm:
        p.append(("napqes:algorithm", a.algorithm))
    if a.param:
        p.append(("napqes:param", a.param))
    if a.primitive:
        p.append(("napqes:primitive", a.primitive))
    if a.fingerprint:
        p.append(("napqes:fingerprint", a.fingerprint))
    if a.risk:
        p += [("napqes:hndl:score", str(a.risk.score)), ("napqes:hndl:tier", a.risk.tier),
              ("napqes:hndl:applies", str(a.risk.hndl).lower()), ("napqes:hndl:reason", a.risk.reason)]
    if a.migration:
        p += [("napqes:migration:target", a.migration.target),
              ("napqes:migration:product", a.migration.product),
              ("napqes:migration:rationale", a.migration.rationale)]
        if a.migration.caveat:
            p.append(("napqes:migration:caveat", a.migration.caveat))
    if a.metadata:
        p.append(("napqes:metadata", json.dumps(a.metadata, sort_keys=True, default=str)))
    return [{"name": k, "value": v} for k, v in p]


def _component(a: CryptoAsset) -> dict:
    if a.asset_type == "library":
        c = {"type": "library", "bom-ref": a.bom_ref, "name": a.name}
        if a.metadata.get("version"):
            c["version"] = a.metadata["version"]
        if a.metadata.get("purl"):
            c["purl"] = a.metadata["purl"]
        c["evidence"] = {"occurrences": _occurrences(a)}
        c["properties"] = _props(a)
        return c

    cp: dict = {}
    m = a.metadata
    if a.asset_type == "algorithm":
        ap = {"primitive": a.primitive or "unknown",
              "executionEnvironment": "unknown", "implementationPlatform": "unknown",
              "certificationLevel": ["unknown"],
              "cryptoFunctions": _functions(a) or ["unknown"]}
        if a.param:
            if a.algorithm in ("ECDSA", "ECDH"):
                ap["curve"] = a.param
            else:
                ap["parameterSetIdentifier"] = a.param
        cl = _classical_level(a)
        if cl is not None:
            ap["classicalSecurityLevel"] = cl
        if a.nist_level is not None:
            ap["nistQuantumSecurityLevel"] = a.nist_level
        cp = {"assetType": "algorithm", "algorithmProperties": ap}
    elif a.asset_type == "certificate":
        cert = {"subjectName": m.get("subject", ""), "issuerName": m.get("issuer", ""),
                "notValidBefore": m.get("not_valid_before"), "notValidAfter": m.get("not_valid_after"),
                "certificateFormat": "X.509"}
        if m.get("signature_algorithm_ref"):
            cert["signatureAlgorithmRef"] = m["signature_algorithm_ref"]
        if m.get("public_key_ref"):
            cert["subjectPublicKeyRef"] = m["public_key_ref"]
        cp = {"assetType": "certificate", "certificateProperties": {k: v for k, v in cert.items() if v}}
    elif a.asset_type == "key":
        kind = m.get("kind", "")
        rc = {"type": "private-key" if "private" in kind else ("public-key" if "public" in kind else "unknown")}
        if a.fingerprint:
            rc["id"] = a.fingerprint
        if a.related:
            rc["algorithmRef"] = a.related[0]
        if a.param and a.param.isdigit():
            rc["size"] = int(a.param)
        if m.get("format"):
            rc["format"] = m["format"]
        cp = {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": rc}
    elif a.asset_type == "protocol":
        proto = m.get("protocol", "unknown")
        pp: dict = {"type": proto if proto in ("tls", "ssh", "ipsec", "ike") else "other"}
        if proto == "tls" and m.get("version"):
            pp["version"] = m["version"].replace("TLSv", "")
            if m.get("cipher_suite"):
                pp["cipherSuites"] = [{"name": m["cipher_suite"], "algorithms": a.related[:4]}]
        if proto == "ssh":
            pp["version"] = "2.0"
        if a.related:
            pp["cryptoRefArray"] = a.related
        cp = {"assetType": "protocol", "protocolProperties": pp}
    if a.oid:
        cp["oid"] = a.oid
    return {"type": "cryptographic-asset", "bom-ref": a.bom_ref, "name": a.name,
            "cryptoProperties": cp, "evidence": {"occurrences": _occurrences(a)},
            "properties": _props(a)}


def _functions(a: CryptoAsset) -> list[str]:
    from . import catalog
    info = catalog.get(a.algorithm or "")
    return list(info.functions) if info else []


def to_cyclonedx(result: ScanResult, crqc_year: int | None = None, scope: list[str] | None = None) -> dict:
    now = datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    comps = [_component(a) for a in result.assets]
    deps = []
    for a in result.assets:
        if not a.related:
            continue
        key = "provides" if a.asset_type == "library" else "dependsOn"
        deps.append({"ref": a.bom_ref, key: list(dict.fromkeys(a.related))})
    props = [{"name": "napqes:cbom:scanned_files", "value": str(result.scanned_files)},
             {"name": "napqes:cbom:scanned_targets", "value": str(result.scanned_targets)},
             {"name": "napqes:cbom:errors", "value": str(len(result.errors))}]
    if crqc_year:
        props.append({"name": "napqes:cbom:crqc_year", "value": str(crqc_year)})
    for s in scope or []:
        props.append({"name": "napqes:cbom:scope", "value": s})
    return {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": now,
            "tools": {"components": [{"type": "application", "group": "EPINeon", "name": TOOL_NAME,
                                      "version": __version__}]},
            "properties": props,
        },
        "components": comps,
        "dependencies": deps,
    }


def dumps(result: ScanResult, **kw) -> str:
    return json.dumps(to_cyclonedx(result, **kw), indent=2, ensure_ascii=False)


# ── reader ───────────────────────────────────────────────────────────────
def from_cyclonedx(doc: dict) -> tuple[ScanResult, dict]:
    """Rebuild a ScanResult from a CBOM written by ``to_cyclonedx``."""
    result = ScanResult()
    for c in doc.get("components", []):
        p = {x["name"]: x["value"] for x in c.get("properties", [])}
        locs = [Location(o["location"], o.get("line"), o.get("additionalContext"))
                for o in c.get("evidence", {}).get("occurrences", [])]
        risk = None
        if "napqes:hndl:tier" in p:
            risk = Risk(int(p["napqes:hndl:score"]), p["napqes:hndl:tier"],
                        p.get("napqes:hndl:applies") == "true", p.get("napqes:hndl:reason", ""))
        mig = None
        if "napqes:migration:target" in p:
            mig = Migration(p["napqes:migration:target"], p.get("napqes:migration:product", ""),
                            p.get("napqes:migration:rationale", ""), p.get("napqes:migration:caveat", ""))
        ap = c.get("cryptoProperties", {}).get("algorithmProperties", {})
        asset = CryptoAsset(
            asset_type=p.get("napqes:asset_type", "library" if c.get("type") == "library" else "algorithm"),
            name=c.get("name", ""), scanner=p.get("napqes:scanner", ""),
            primitive=p.get("napqes:primitive", ap.get("primitive", "unknown")),
            status=p.get("napqes:status", "unknown"), algorithm=p.get("napqes:algorithm"),
            param=p.get("napqes:param"), nist_level=ap.get("nistQuantumSecurityLevel"),
            oid=c.get("cryptoProperties", {}).get("oid"), fingerprint=p.get("napqes:fingerprint"),
            confidence=p.get("napqes:confidence", "high"), locations=locs,
            metadata=json.loads(p["napqes:metadata"]) if "napqes:metadata" in p else {},
            risk=risk, migration=mig, bom_ref=c.get("bom-ref", ""))
        result.assets.append(asset)
    by_ref = {a.bom_ref: a for a in result.assets}
    for d in doc.get("dependencies", []):
        a = by_ref.get(d.get("ref"))
        if a:
            a.related = list(d.get("dependsOn", []) or d.get("provides", []))
    meta = {x["name"]: x["value"] for x in doc.get("metadata", {}).get("properties", [])}
    result.scanned_files = int(meta.get("napqes:cbom:scanned_files", 0))
    result.scanned_targets = int(meta.get("napqes:cbom:scanned_targets", 0))
    info = {"timestamp": doc.get("metadata", {}).get("timestamp"),
            "crqc_year": int(meta["napqes:cbom:crqc_year"]) if "napqes:cbom:crqc_year" in meta else None,
            "scope": [x["value"] for x in doc.get("metadata", {}).get("properties", [])
                      if x["name"] == "napqes:cbom:scope"],
            "errors": int(meta.get("napqes:cbom:errors", 0))}
    return result, info
