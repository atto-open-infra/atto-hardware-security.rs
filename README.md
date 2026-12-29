# atto-hardware-security.rs

Collect Linux CPU evidence and check sibling placement.

## Scope

Inventory accepts a Linux sysfs CPU directory. Missing evidence fails the read. An independent verifier must evaluate mitigation values, hardware coverage and epoch freshness. Supply every sibling reservation to can_reserve. The predicate does not set thread affinity.

## Verification

Linux and Rust 1.96 were used for the initial tests. This crate has no sibling repository dependencies.

Run `cargo test --locked` from this directory. This is a reference implementation. Production multi-tenant isolation and Spectre protection remain unqualified.
