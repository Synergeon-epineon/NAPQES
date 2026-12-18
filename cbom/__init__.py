"""NAPQES CBOM & Discovery.

Inventories the cryptography an organisation already runs: algorithms,
keys, certificates, protocols and crypto libraries. Ranks each asset by
Harvest-Now-Decrypt-Later (HNDL) exposure, maps it to a post-quantum
replacement, and emits a CycloneDX 1.6 CBOM.

Entry point: ``python -m cbom --help``.
"""

__version__ = "0.1.0"
TOOL_NAME = "napqes-cbom"
