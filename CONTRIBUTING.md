# Contributing to Miso

Make changes in a branch and keep the client, controller and worker compatible with already enrolled devices. A developer should be able to upgrade without changing their identity or waking a sleeping VM.

## Run locally

Use macOS for the full client suite, a Go toolchain matching [go.mod](go.mod) and Python 3.12 or newer. A Linux host can build the controller and guest. Tests for macOS Keychain and editor integration require macOS.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install boto3 cryptography PyYAML
make check
```

The default checks use synthetic identities and cloud resources. They compile Linux binaries and assemble the image input locally. Dependency downloads may need a network connection. No AWS credentials, live VM, Tailscale registration or model-provider account are needed. Use a disposable directory for outputs.

## Pull requests

- Explain the user-visible behavior, include a regression test and update the CLI help or affected guide.
- Test interruption, retries and repeated requests for state changes. For identity changes, include a different user, a different device, expired access and a revoked assignment.
- Use the example deployment values in tests. Keep company identifiers, real enrollment material, cloud inventories and telemetry out of commits and logs.
- Record which checks ran and which require live infrastructure. Keep real deployment work separate from a source change. Never run image preparation on a developer workstation.

Report security issues using the [security policy](SECURITY.md). Contributions are made under the [Apache License 2.0](LICENSE).
