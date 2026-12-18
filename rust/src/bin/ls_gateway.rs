//! LegacyShield gateway, `ls_gateway`.
//!
//! A pair of bump-in-the-wire proxies that protect Modbus TCP and DNP3 (over
//! TCP) links with NAPQES v8, with no change to the master or the field
//! device. Run one instance with `"role": "client"` next to the master
//! (SCADA / DCS / HMI) and one with `"role": "server"` next to the PLC / RTU.
//! See [`napqes::gateway`] for the connection model and failure behaviour.
//!
//! # Example configuration (`gateway_config.json`)
//!
//! Client side (next to the master):
//!
//! ```json
//! {
//!   "role": "client",
//!   "protocols": ["modbus"],
//!   "modbus_listen": "0.0.0.0:502",
//!   "modbus_tunnel_peer": "gw-server.plant.local:5502",
//!   "kem_peer_addr": "gw-server.plant.local:5600",
//!   "kem_psk_file": "/etc/legacyshield/kem_psk.hex",
//!   "kem_accept_suites": ["FrodoKEM-1344-SHAKE"],
//!   "kem_rekey_interval_secs": 3600,
//!   "siem_addr": "siem.plant.local:514"
//! }
//! ```
//!
//! Server side (next to the PLC):
//!
//! ```json
//! {
//!   "role": "server",
//!   "protocols": ["modbus"],
//!   "modbus_tunnel_listen": "0.0.0.0:5502",
//!   "modbus_target": "192.168.10.20:502",
//!   "kem_listen_addr": "0.0.0.0:5600",
//!   "kem_psk_file": "/etc/legacyshield/kem_psk.hex",
//!   "kem_suite": "FrodoKEM-1344-SHAKE",
//!   "siem_addr": "siem.plant.local:514"
//! }
//! ```
//!
//! The key exchange combines FrodoKEM (default FrodoKEM-1344-SHAKE), an
//! ephemeral X25519 exchange and the PSK; see [`napqes::kem_exchange`].
//! `kem_suite` and `kem_accept_suites` may name `FrodoKEM-640-SHAKE`,
//! `FrodoKEM-976-SHAKE` or `FrodoKEM-1344-SHAKE`. On links slower than about
//! 64 kbit/s, raise `kem_exchange_timeout_secs` (default 15).
//!
//! Instead of the KEM fields, `key_store_path` selects pre-shared NAPQES keys
//! (offline / air-gapped commissioning).

use clap::Parser;

#[derive(Parser, Debug)]
#[command(name = "ls_gateway", about = "LegacyShield NAPQES OT gateway")]
struct Cli {
    /// Path to the JSON configuration file.
    #[arg(short, long, default_value = "gateway_config.json")]
    config: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    napqes::self_test::run_power_on_self_tests()
        .map_err(|e| format!("power-on self-tests failed: {}", e))?;
    let cli = Cli::parse();
    let text = std::fs::read_to_string(&cli.config)
        .map_err(|e| format!("cannot read config '{}': {}", cli.config, e))?;
    let config: napqes::gateway::GatewayConfig = serde_json::from_str(&text)
        .map_err(|e| format!("config '{}': {}", cli.config, e))?;
    eprintln!("[ls_gateway] {} starting ({:?} side)", env!("CARGO_PKG_VERSION"), config.role);
    napqes::gateway::run(config).await?;
    Ok(())
}
