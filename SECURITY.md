# Security policy

For a suspected security issue, use [GitHub private vulnerability reporting](https://github.com/probelabs/miso/security/advisories/new). Please keep reports private. Include the Miso commit, affected component, expected behavior, impact and reproduction using synthetic data. Omit credentials, private keys, operator state, personal data and customer logs.

The project currently maintains the main branch. Operators should evaluate changes against their deployed build and retain the exact version used to create every image.

## Trust boundaries

- The controller verifies a device on the configured tailnet, the user and their assignment. Keep enrollment and SSH relay access scoped to authorized members. A configured CLI contains public trust material only.
- Treat the guest as controlled by its developer. Network controls and IAM must enforce isolation independently of processes running inside the VM.
- The provisioning worker has separate permissions. Protect the deployment journal, template bucket, worker disk and controller identity. Reconcile any interrupted enrollment and check that temporary permissions were removed.
- A preview can accept writes. Use authenticated test apps and stop sharing after use.
- Rotate credentials on suspected exposure. Review retained instance identities and confirmed access before resuming enrollment.
