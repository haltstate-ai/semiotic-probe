# HaltState Semiotic Probe

The Semiotic Probe connects a registered model agent to the HaltState probe
endpoint over HTTPS. It derives an in-memory Ed25519 key from the agent's
credentials, completes enrollment when required, and signs its polling
requests. When it receives a valid job, it hands the raw prompt and a
128-token output limit to an application-provided model hook, then submits
the resulting transcript.

Supply a fresh model call with no conversation history, memory, retrieval,
tools, or side effects. Run individual polling cycles or use the connection
lifecycle described in each language guide.

Patent pending.

Licensed under AGPL-3.0-only (see LICENSE).

## Install and use

Each add-on builds against the matching HaltState SDK commit on GitHub.
These SDK versions and the Semiotic Probe add-ons are not on package registries
yet. The language guides show how to install from GitHub source and connect
the probe to your SDK client.

| Language | Add-on | Install and usage | SDK repository |
| --- | --- | --- | --- |
| Python | `haltstate-semiotic-probe` | [Python guide](python/README.md) | [sdk-python](https://github.com/haltstate-ai/sdk-python) |
| TypeScript | `@haltstate/semiotic-probe` | [TypeScript guide](typescript/README.md) | [sdk-typescript](https://github.com/haltstate-ai/sdk-typescript) |
| Go | `github.com/haltstate-ai/semiotic-probe/go` | [Go guide](go/README.md) | [sdk-go](https://github.com/haltstate-ai/sdk-go) |
| Java | `ai.haltstate:haltstate-semiotic-probe` | [Java guide](java/README.md) | [sdk-java](https://github.com/haltstate-ai/sdk-java) |
| Rust | `haltstate-semiotic-probe` | [Rust guide](rust/README.md) | [sdk-rust](https://github.com/haltstate-ai/sdk-rust) |
