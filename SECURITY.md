# Security policy

For a suspected security issue, use [GitHub private vulnerability reporting](https://github.com/probelabs/miso/security/advisories/new). Please keep reports private. Include the Miso commit, affected component, expected behavior, impact and reproduction using synthetic data. Omit credentials, private keys, operator state, personal data and customer logs.

The project currently maintains the main branch. Operators should evaluate changes against their deployed build and retain the exact version used to create every image.

## Operating Miso

Before granting access, check [controller trust and device ownership](docs/enrollment.md#controller-trust). Before maintenance, identify the deployment’s [renewal procedure](docs/rotation.md). If provisioning stops unexpectedly, [check temporary permissions](docs/team-operations.md#recover-interrupted-bootstrap) before retrying.

## Trust boundaries

- For discovery, restrict `tag:miso-controller` to trusted administrators. Automatic approval requires one tagged controller on an independently approved stable tailnet ID. For interactive setup, compare the controller certificate fingerprint with an operator-provided copy before accepting. Stop on a mismatch.
- A managed identity takes precedence over discovery. Keep the file root-owned or distribute the configured binary through an authenticated channel. Never embed private keys.
- The controller verifies a device on the configured tailnet, the user and their assignment. Keep enrollment and SSH relay access scoped to authorized members.
- Treat the guest as controlled by its developer. Network controls and IAM must enforce isolation independently of processes running inside the VM.
- The provisioning worker has separate permissions. Protect the deployment journal, template bucket, worker disk and controller identity. Reconcile any interrupted enrollment and check that temporary permissions were removed.
- A preview can accept writes. Use authenticated test apps and stop sharing after use.
- Rotate credentials on suspected exposure. Review retained instance identities and confirmed access before resuming enrollment.
