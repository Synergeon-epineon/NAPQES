//! Portal-shield cryptographic core (see `docs/NAPQES_PORTAL_SHIELD_SPEC.md`).
//!
//! Pure Rust, no I/O: builds natively and for `wasm32-unknown-unknown`.
//! HPKE (RFC 9180) base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
//! export-only AEAD, feeding a NAPQES v8 inner layer and an AES-256-GCM
//! outer layer.

pub mod hpke;
pub mod policy;
pub mod schedule;
