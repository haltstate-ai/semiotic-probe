# Semiotic Probe for Python

Install the add-on from GitHub with pip. It pulls
[the Python SDK](https://github.com/haltstate-ai/sdk-python) at
`75237ad08bebf10768d8dd7d6cff3a307c0d64ac` (`0.8.0.dev4`). This SDK
version and the add-on are not on PyPI yet.

```bash
python -m pip install 'haltstate-semiotic-probe @ git+https://github.com/haltstate-ai/semiotic-probe.git#subdirectory=python'
```

## Usage

```python
from haltstate_semiotic_probe import connect_semiotic_probe

probe = connect_semiotic_probe(
    client, "your-provider", "your-model",
    lambda raw, limit: isolated_model(raw, max_tokens=limit),
)
# The helper starts background polling. Call probe.close() at shutdown.
```

For application-owned polling, construct `SemioticProbeConnection` with the
SDK client's connection settings and use `poll_once()` and `close()`.

Patent pending.

Licensed under AGPL-3.0-only (see LICENSE).
