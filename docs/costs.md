# Estimate workstation costs

[Organization setup](organization.md#plan-the-deployment) · [Inventory inputs](team-operations.md#map-the-stack-outputs)

Use the [repository calculator](../tools/costs.py) to explore how active hours change costs. These examples use the rates stored in the repository, 300 GiB of disk per developer, 125 MiB/s root throughput and 50 GB of NAT traffic per developer. Refresh the inputs for your region and account before committing a budget.

```sh
python3 tools/costs.py --gp3 125
```

The four output columns are monthly running hours **per workstation**. Each cell is the estimated **fleet total in USD** before the additional team worker and exchange allowance.

| Standard VMs | 120 h | 180 h | 240 h | 730 h |
| ---: | ---: | ---: | ---: | ---: |
| 1 | $145.08 | $165.81 | $186.55 | $355.89 |
| 5 | $440.92 | $544.60 | $648.28 | $1,495.00 |
| 20 | $1,550.32 | $1,965.04 | $2,379.76 | $5,766.64 |

The calculator also prints a 50-machine scenario. The shared deployment supports 20. Use `--gb` to model different traffic, `--gp3 250` for higher throughput, or `--size memory` and `--size large` for other machine profiles.

## Why the worker reserves more

For 20 developers at 180 hours each, adding the minimum $65 team overhead gives **$2,030.04/month**. Hibernation saves running compute. The disks, controller, monitoring and network still cost money. Editor reconnects and open sessions can increase runtime.

The [team admission check](../tools/selfservice.py) reserves **744 hours for every configured slot**. For a fresh 20-slot deployment with no retained guests, the same model rounds up to $5,864 before overhead, or $5,929 with $65 overhead. Supply your actual reviewed overhead in `worker_exchange_monthly_usd`. The $6,600 limit controls admissions. It cannot cap your AWS invoice.

## Check actual spend

Set independent AWS billing alerts. The [spend report](../infra/aws/spend.py) uses observed minutes and partial shared costs. Check missing samples before comparing periods. Reconcile the subtotal against AWS billing, including snapshots, monitoring, other traffic, taxes and discounts.
