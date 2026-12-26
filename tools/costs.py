"""Pilot cost sensitivity. AWS Price List, Ohio, 2026-12-23, Linux on demand."""

from argparse import ArgumentParser

PROFILE = {"standard": 0.3456, "memory": 0.5292, "large": 0.6912}


def estimate(n, hours, rate=PROFILE["standard"], throughput=125, gb=50, *, retained=0):
    # 1 NAT + its public IPv4, controller, guard, their root disks, dashboard.
    # Reserve $5 for DNS, AMI and short-lived bootstrap overhead.
    shared = 730 * (0.045 + 0.005 + 0.0208 + 0.0104) + 48 * 0.08 + 3 + 5
    # Metric upper estimate before free tier, one API call per minute.
    if not 0 <= retained <= n:
        raise ValueError("invalid retained seat count")
    per = hours * rate + 500 * 0.08 + (throughput - 125) * 0.04
    per += 11 * 0.30 + 730 * 60 * 0.00001 + gb * 0.045 + 50 * 0.05
    return n * per + shared - retained * (500 - 300) * 0.08


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    p.add_argument("--size", choices=PROFILE, default="standard")
    p.add_argument("--gp3", type=int, choices=[125, 250, 500], default=125)
    p.add_argument("--gb", type=int, default=50, help="GB through NAT per developer")
    args = p.parse_args()
    for n in (1, 5, 20, 50):
        print(
            n,
            *[
                f"${estimate(n, h, PROFILE[args.size], args.gp3, args.gb):,.2f}"
                for h in (120, 180, 240, 730)
            ],
        )
