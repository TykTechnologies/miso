# Renew a workstation device certificate

## On the assigned Mac

The CLI warns on standard error during normal use starting ten days before the device certificate expires and thirty days before the controller certificate expires. These are local warnings. They cannot monitor an unused Mac, the Tailscale node keys, guest certificates or the telemetry credential. Track those dates separately. A warning alone does not renew a certificate.

Run `miso login --renew` on the assigned Mac. Send only the resulting `renewal.json` over the approved internal channel. Verify the employee is still authorized and confirm the stable tailnet, user ID and device node independently. A renewal keeps the same device key. For a lost device or changed key, stop and use the reviewed replacement process.

## Choose the operator procedure

| Assignment | Procedure |
| --- | --- |
| Shared AWS team with S3 exchange | Keep the public renewal request and escalate to the deployment operator. The file replacement steps below do not update the S3 exchange. This repository has no end-to-end team renewal command. |
| [Mounted filesystem exchange](provisioner.md) | Follow [dynamic assignment](#dynamic-assignment) with both services stopped. |
| Fixed seat in controller configuration | Follow [static assignment](#static-assignment). |

For the filesystem and fixed-seat procedures, arrange downtime and confirm there are no active jobs or sessions. Stop the provisioning timer, worker and controller. Verify the worker has released its lock, no pending or incomplete provisioning journal exists, and all bootstrap grants are closed. Preserve a protected rollback copy. Work on verified offline copies in a private directory. Use the deployment's matching operator tools.

## Dynamic assignment

Verify the pair against the approved pool and inventory, including slot, generation, owner, device, EC2 instance, SSH keys and guest certificate. A matching pair alone cannot establish its origin. Copy `requests/SLOT.json` and `ready/SLOT.json` as the two inputs below. Use the independently verified stable tailnet ID.

```sh
python3 tools/renew_reservation.py staged \
  --request snapshot/request.json --ready snapshot/ready.json \
  --public renewal.json --tailnet "$TAILNET_ID"
```

The helper stages two files only. It makes no AWS calls. Check that the only changes are `device.client_cert_pem` in `request.json` and `seat.DeviceSHA256` in `ready.json`. Compare the live state with the snapshot again. After review, install both files under their original slot names while both services remain stopped. Preserve their respective owners, exchange group and mode 0640. Replace each file atomically and verify both before restart. On a partial write restore both originals while stopped. Never rotate guest credentials or change the wake list for this operation.

## Static assignment

Use the verified controller `config_json` snapshot. If it contains `Enrollment`, preserve the entire object separately and omit only that property from the **offline copy** used as `static.json`. Run the existing operator flow.

```sh
python3 tools/enroll.py renew staged --assignment static.json --public renewal.json
```

Restore the original `Enrollment` object unchanged in the staged configuration if it was present. Compare against the complete initial snapshot. Only the intended static seat's fingerprint may differ. Preserve the updated `seat.json` and synchronize the controller and worker inventory copies during the same reviewed maintenance window.

For either path, restart the controller, check the assignment and monitoring, and verify that the prior certificate is denied. The developer repeats `miso login --renew` to verify and activate the new certificate, then checks `miso status`. Re-enable the worker and timer after validating the inventory and authorization. Never restore a revoked identity.

## Retire an abandoned request that never launched

An old lease alone proves nothing. Stop the controller, worker and timer as above. Verify there is no ready record or provisioning journal and no pending AWS operation. In the correct account and region, independently verify the absence of a stack, bootstrap secret, instance, disks, IAM grants and wake-list entry for the slot, generation and owner. Review launch history and audit logs. Any uncertainty or prior launch requires operator reconciliation, never automated reuse.

Only after administrator review, archive the request, lease and any matching error marker together outside the exchange. Retire the generation in both pool configurations. Verify both inventories and restart under the approved procedure. Use a fresh slot and generation for future allocations.
