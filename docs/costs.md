# Workstation costs

[Organization setup](organization.md#plan-the-deployment) · [Inventory inputs](team-operations.md#map-the-stack-outputs)

## Check actual spend

Install the same CLI as developers with `go install github.com/probelabs/miso/cmd/miso@latest`. Both reports below return JSON and use your existing AWS credentials. They require no Python, running workstation or access to the controller. Use `AWS_PROFILE` to select credentials. The CLI checks the AWS account against the organization profile before querying costs.

```sh
# Current UTC month, using the default ~/miso-operator workspace
miso org spend

# Previous month or known assignments, using an org profile directly
miso org spend --profile profile.json --month 2026-01 \
  --assignment dev01:g1 --assignment dev02:g1
```

Use `--dir DIR` for a different initialized workspace. Repeat `--assignment SLOT:GENERATION` for each generation used that month, including retired ones. Without explicit mappings the report leaves seat charges unallocated. It never guesses an owner.

- `tagged_usd` is the monthly unblended cost in USD for the linked account and its workstation project tag. It excludes untagged resources. AWS may revise the figure when `aws_estimated` is true.
- `by_category_usd` breaks the same total down by seat, known shared or validation stacks, and unallocated costs. Check `assignments_without_rows` and `unallocated_detail_usd` before drawing conclusions. The command checks the group sum against the total.
- The operator needs `ce:GetCostAndUsage`. Enable the `Project` and `aws:cloudformation:stack-name` cost allocation tags for attribution. [AWS charges for Cost Explorer requests](https://aws.amazon.com/aws-cost-management/aws-cost-explorer/pricing/). A report requests the tagged total and each page of the breakdown.

## Compare usage with telemetry

Use `--days 1` through `--days 7` for a rolling estimate from EC2 and CloudWatch. This mode needs `ec2:DescribeInstances`, `ec2:DescribeVolumes`, `ec2:DescribeNatGateways` and `cloudwatch:GetMetricStatistics`. Use one VPC per report. Replace the example IDs and slot with values from your deployment.

```sh
miso org spend --days 1 \
  --controller i-11111111111111111 --guard i-22222222222222222 \
  --seat dev01:i-33333333333333333:standard:125:500
```

Repeat `--seat` for additional machines. Each entry specifies the slot, instance ID, size (`standard`, `memory` or `large`), root throughput in MiB/s (125, 250 or 500) and total disk capacity in GiB. The last two default to 125 and 500. Use `:250:300` for a 250 MiB/s root on an older two-volume machine.

Compare `seat_usd` with OpenTelemetry over the same observed minutes. A conflicting minute counts once as running. Check `minutes_missing` and `missing_nat_counters` for gaps. The report excludes the latest three minutes to allow telemetry to arrive.

`partial_estimate_usd` counts observed compute, elapsed disk charges, the selected controller and guard since their latest launch, and available NAT costs. It omits other hosts such as the provisioning worker, snapshots and discounts. `if_all_missing_minutes_running_usd` shows how much missing compute could add. These estimates overlap the monthly AWS charges. Never add them together.

This replaces `spend.py --month` and `dashboard.py --reconcile DAYS`. Dashboard publishing and worker admission are unchanged.

## Plan monthly capacity

The [worker's calculator](../tools/costs.py) models how active hours change costs. These examples use the rates stored in the repository, 500 GiB of disk per developer, 125 MiB/s root throughput and 50 GB of NAT traffic per developer. Refresh the inputs for your region and account before committing a budget.

The four output columns are monthly running hours **per workstation**. Each cell is the estimated **fleet total in USD** before the additional team worker and exchange allowance.

| Standard VMs | 120 h | 180 h | 240 h | 730 h |
| ---: | ---: | ---: | ---: | ---: |
| 1 | $161.08 | $181.81 | $202.55 | $371.89 |
| 5 | $520.92 | $624.60 | $728.28 | $1,575.00 |
| 20 | $1,870.32 | $2,285.04 | $2,699.76 | $6,086.64 |

The calculator also prints a 50-machine scenario. The shared deployment supports 20. Use `--gb` to model different traffic, `--gp3 250` for higher throughput, or `--size memory` and `--size large` for other machine profiles.

## Why the worker reserves more

For 20 developers at 180 hours each, adding the minimum $65 team overhead gives **$2,350.04/month**. Hibernation saves running compute. The disks, controller, monitoring and network still cost money. Editor reconnects and open sessions can increase runtime.

The [team admission check](../tools/selfservice.py) reserves **744 hours for every configured slot**. For a fresh 20-slot deployment with no retained guests, the same model rounds up to $6,184 before overhead, or $6,249 with $65 overhead. Supply your actual reviewed overhead in `worker_exchange_monthly_usd`. The $7,300 limit controls admissions. It cannot cap your AWS invoice.
