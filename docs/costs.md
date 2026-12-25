# Estimating workstation costs

Run `python3 tools/costs.py --gp3 250` to compare fleet sizes and monthly runtime scenarios. Use `--size memory` or `--size large` for other profiles. The rates in the [calculator](../tools/costs.py) are illustrative Ohio list prices. Refresh them before making a budget decision.

The estimate includes compute, storage, a network allowance, monitoring and shared infrastructure. Stopping a VM saves running compute. Disks, the controller, network and shared services still cost money.

The [spend report](../infra/aws/spend.py) uses observed minutes and partial shared costs. Missing samples are reported separately. Its subtotal excludes costs such as snapshots, monitoring, out-of-scope traffic, taxes and discounts. Use AWS billing to reconcile the invoice.
