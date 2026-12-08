# Semiotic Probe for TypeScript

The add-on uses [the TypeScript SDK](https://github.com/haltstate-ai/sdk-typescript)
at `49662f00db9434b6389035bb93f207bac94a2cd7` (`2.0.0-dev.4`). This SDK
version and the add-on are not on npm yet.

Clone the probe repository, then build and test from its `typescript` directory.
The locked install fetches and builds the pinned SDK from GitHub.

```bash
git clone https://github.com/haltstate-ai/semiotic-probe.git
cd semiotic-probe/typescript
npm ci
npm test
npm pack
```

In your application, install the same SDK pin as a direct dependency, then install
the add-on tarball. Set `PROBE_TARBALL` to the archive produced by `npm pack`.

```bash
npm install 'git+https://github.com/haltstate-ai/sdk-typescript.git#49662f00db9434b6389035bb93f207bac94a2cd7'
npm install "$PROBE_TARBALL"
```

## Usage

```ts
import { connectSemioticProbe } from '@haltstate/semiotic-probe';

const probe = connectSemioticProbe(
  client, 'your-provider', 'your-model', (raw, limit) => isolatedModel(raw, limit),
);
// The helper starts background polling. Call probe.close() at shutdown.
```

For a single cycle, construct `SemioticProbeConnection` with the SDK client's
connection settings and call `await probe.pollOnce()`, then `probe.close()`.

Patent pending.

Licensed under AGPL-3.0-only (see LICENSE).
