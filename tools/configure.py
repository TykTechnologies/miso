"""Prepare a fresh, private build tree from a reviewed Miso Git commit."""
import argparse
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import tarfile


def substitutions(profile):
    if set(profile) != {"account", "domain", "pilot_login", "primary", "team"}:
        raise ValueError("expected account, domain, pilot_login, primary and team")
    account, domain = profile["account"], profile["domain"]
    if not re.fullmatch("[0-9]{12}", account):
        raise ValueError("invalid account")
    if len(domain) > 253 or not all(re.fullmatch("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", part)
                                    for part in domain.split(".")) or "." not in domain:
        raise ValueError("invalid domain")
    user, _, suffix = profile["pilot_login"].partition("@")
    if not re.fullmatch("[a-z0-9._+-]{1,64}", user) or suffix != domain:
        raise ValueError("pilot login must belong to the approved domain")
    nets = [ipaddress.IPv4Network(profile[key]) for key in ("primary", "team")]
    if nets[0] == nets[1] or any(n.prefixlen != 24 or not n.subnet_of(ipaddress.IPv4Network("10.0.0.0/8")) for n in nets):
        raise ValueError("use two distinct /24 networks in 10.0.0.0/8")
    return {"123456789012": account, "example.org": domain, "example[.]org": domain.replace(".", "[.]"),
            "pilot@example.org": profile["pilot_login"],
            "10.90.40": str(nets[0].network_address)[:-2], "10.90.41": str(nets[1].network_address)[:-2]}


def configure(root, profile):
    values = substitutions(profile)
    # One pass, including when a deployment swaps the two reference networks.
    tokens = re.compile("|".join(re.escape(k) for k in values))
    for folder in ("internal", "image", "infra", "tools", "packaging"):
        for path in (root / folder).rglob("*"):
            if path.suffix not in {".go", ".sh", ".py", ".yaml", ".service"} or path.name in ("configure.py", "test_configure.py"):
                continue
            source = path.read_text()
            changed = tokens.sub(lambda m: values[m[0]], source)
            if source != changed:
                path.write_text(changed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", type=Path)
    parser.add_argument("output", type=Path, help="new directory outside the repository")
    args = parser.parse_args()
    source = Path(__file__).resolve().parents[1]
    profile = json.loads(args.profile.read_text())
    substitutions(profile)
    if args.output.resolve().is_relative_to(source):
        parser.error("keep private builds outside the repository")
    args.output.mkdir(mode=0o700)
    with subprocess.Popen(["git", "archive", "HEAD"], cwd=source, stdout=subprocess.PIPE) as archive:
        with tarfile.open(fileobj=archive.stdout, mode="r|") as tree:
            tree.extractall(args.output, filter="data")
        if archive.wait():
            raise RuntimeError("git archive failed, discard this build")
    configure(args.output, profile)


if __name__ == "__main__":
    main()
