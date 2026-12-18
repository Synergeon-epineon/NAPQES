# NAPQES Cryptographic Module: Finite State Model

**Module:** NAPQES Cryptographic Module (Rust crate `napqes` v0.1.0)
**Date:** 2026-12-07
**Status:** DRAFT, pending CMT lab review
**Reference:** ISO/IEC 19790:2012 section 7.11; implementation in `rust/src/self_test.rs`
(`POST_STATE`, built with `--features fips_gate`)

---

## 1. States

| # | State | `POST_STATE` value | Description | Crypto services available |
|---|---|---|---|---|
| S0 | Power off / not loaded | — | Module not loaded in a process | None |
| S1 | Pre-operational (not run) | `POST_NOT_RUN` (0) | Loaded; `run_power_on_self_tests()` not yet called | None: every gated entry point returns `NotOperational` |
| S2 | Self-test | `POST_RUNNING` (1) | POST executing under `POST_LOCK` | Only the KATs on the POST thread (`IN_POST`); other threads wait |
| S3 | Operational | `POST_PASSED` (2) | All self-tests passed | All services (section 3) |
| S4 | Error | `POST_FAILED` (3) | A self-test or conditional test failed | None. Sticky: only a process restart leaves this state |

## 2. Transitions

| # | From | To | Trigger |
|---|---|---|---|
| T1 | S0 | S1 | Process loads the module |
| T2 | S1 | S2 | Caller invokes `run_power_on_self_tests()` |
| T3 | S2 | S3 | KAT-0, KAT-1 to KAT-8 and INT-1/INT-2 all pass |
| T4 | S2 | S4 | Any self-test fails, returning `SelfTestError` |
| T5 | S3 | S4 | Conditional test fails: CRNG stuck-generator check (`enter_error_state()`) |
| T6 | S3 | S3 | `run_power_on_self_tests()` called again (on-demand self-test): re-runs and stays in S3 on success, otherwise T4 |
| T7 | S4 | S4 | Any call, including `run_power_on_self_tests()`, returns `NotOperational` |
| T8 | S1, S3, S4 | S0 | Process exits |

Self-test order inside S2: KAT-0 (HMAC-SHA-256 CAST) runs first, so the HMAC used by the INT-2
software integrity test has passed its CAST before INT-2 runs last.

```
        load              run_power_on_self_tests()          all pass
  S0 ─────────► S1 ──────────────────────────────► S2 ───────────────► S3 ◄──┐
   ▲                                               │                   │  │   │ on-demand
   │                                          fail │       CRNG fail   │  └───┘ re-test
   │                                               ▼                   │
   └──────────── process exit ◄──────────────── S4 ◄───────────────────┘
                                         (sticky; every call refused)
```

## 3. Services by state

| Service | S1 | S2 | S3 | S4 |
|---|---|---|---|---|
| v8 / v7 encrypt and decrypt | Refused | POST thread only | Allowed | Refused |
| Key generation (`generate_prime_numbers`, `generate_v8_key`, `NapqesKey::generate`) | Refused | POST thread only | Allowed | Refused |
| KEM encapsulate / decapsulate (non-approved) | Refused | POST thread only | Allowed | Refused |
| `run_power_on_self_tests` | Allowed (T2) | Blocks on `POST_LOCK` | Allowed (T6) | Returns `NotOperational` |
| `zeroize_key`, `is_prime`, `validate_key` (no security function) | Allowed | Allowed | Allowed | Allowed |
| Status output (`Result` / `SelfTestError`) | Allowed | Allowed | Allowed | Allowed |

## 4. Error indication

Every refused call returns `Err(SelfTestError::NotOperational)` (or its `String` form on
`Result<_, String>` entry points). No cryptographic output (ciphertext, plaintext or key
material) is produced in S1, S4, or on threads other than the POST thread in S2.

## 5. Verification

- `self_test::tests::cvf47_gate_decision_table`: the admission rule for every (state, thread) pair.
- `self_test::fips_gate_tests::concurrent_callers_wait_for_post`: S2 blocks other threads.
- `rust/tests/fips_gate.rs` (`fault_injection`): T4 is sticky.
- `rust/tests/fips_crng.rs` (`fault_injection`, `legacy-v7`): T5 is sticky.
