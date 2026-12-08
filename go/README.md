# Semiotic Probe for Go

Install the add-on from GitHub in your application's Go module.
It requires [the Go SDK](https://github.com/haltstate-ai/sdk-go) at
`v1.0.2-0.20261207233539-4e9bae704ed8`, the pseudo-version for
`4e9bae704ed8b258dcbb2c7265176991b40c4507`. The add-on and this SDK
revision have no tagged module releases. Go can resolve the commits through
the standard module infrastructure.

```bash
go get github.com/haltstate-ai/semiotic-probe/go@main
```

## Usage

```go
import "github.com/haltstate-ai/semiotic-probe/go"

// Inside a function with an SDK client and an isolatedModel implementation:
probe, err := semioticprobe.NewSemioticProbeConnection(client, "your-provider", "your-model", isolatedModel)
if err != nil {
    return err
}
defer probe.Close()
_, err = probe.PollOnce(ctx)
```

Use `ConnectSemioticProbe` to start background polling during construction.

Patent pending.

Licensed under AGPL-3.0-only (see LICENSE).
