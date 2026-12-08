# Semiotic Probe for Rust

Add the source dependency to your application's `Cargo.toml`. The probe
uses [the Rust SDK](https://github.com/haltstate-ai/sdk-rust) at
`aa7596bc11cb1caa76ca5b2c2803727c19e76a9d` (`0.2.0-dev.3`). This SDK
version and the add-on are not on crates.io yet.

```toml
[dependencies]
haltstate = { git = "https://github.com/haltstate-ai/sdk-rust", rev = "aa7596bc11cb1caa76ca5b2c2803727c19e76a9d" }
haltstate-semiotic-probe = { git = "https://github.com/haltstate-ai/semiotic-probe" }
```

To test the add-on, run `cargo test` from the probe repository's `rust` directory.

## Usage

```rust
use haltstate_semiotic_probe::{connect_semiotic_probe, IsolatedProbeHook};

// In an async context with an SDK client and an application-owned hook:
let hook: IsolatedProbeHook = std::sync::Arc::new(isolated_model);
let mut probe = connect_semiotic_probe(&client, "your-provider".into(), "your-model".into(), hook)?;
let _ = probe.poll_once().await?;
probe.close();
```

The hook is synchronous. Bridge async provider calls in your own runtime
before calling the connection.

Patent pending.

Licensed under AGPL-3.0-only (see LICENSE).
