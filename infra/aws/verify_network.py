"""Read-only EC2 network audit. Supply every guest attached to the pilot, including stopped machines."""

import argparse
import re
from pathlib import Path

import yaml
from dashboard import ACCOUNT, INSTANCE, MAX_SEATS, REGION, parse_seat, verify_ids


def filtered(ec2, operation, key, name, values):
    pages = ec2.get_paginator(operation).paginate(Filters=[{"Name": name, "Values": values}])
    for page in pages:
        yield from page[key]


def check_rules(ec2, relay, guard, guest):
    # DescribeSecurityGroupRules returns one record per peer, including any
    # extra CIDR or prefix list on an otherwise permitted port.
    expected = {
        (relay, "out", 443, "0.0.0.0/0"),
        (relay, "out", 22, guest),
        (relay, "out", 9443, guest),
        (guard, "in", 3128, guest),
        (guard, "out", 443, "0.0.0.0/0"),
        (guest, "in", 22, relay),
        (guest, "in", 9443, relay),
        (guest, "out", 3128, guard),
    }
    rules = filtered(
        ec2, "describe_security_group_rules", "SecurityGroupRules", "group-id", [relay, guard, guest]
    )
    for rule in rules:
        peer = rule.get("ReferencedGroupInfo", {}).get("GroupId") or rule.get("CidrIpv4")
        direction = "out" if rule["IsEgress"] else "in"
        entry = (rule["GroupId"], direction, rule.get("FromPort"), peer)
        if rule["IpProtocol"] != "tcp" or rule.get("ToPort") != entry[2] or entry not in expected:
            raise ValueError(f"unexpected security group rule on {entry[0]} ({direction})")
        expected.remove(entry)
    if expected:
        raise ValueError(f"missing security group rules: {sorted(expected)}")


def routes_for(ec2, vpc, subnet):
    tables = list(filtered(ec2, "describe_route_tables", "RouteTables", "association.subnet-id", [subnet]))
    if (
        len(tables) != 1
        or tables[0]["VpcId"] != vpc
        or not any(
            a.get("SubnetId") == subnet and a["AssociationState"]["State"] == "associated"
            for a in tables[0]["Associations"]
        )
    ):
        raise ValueError(f"expected an explicit route table association for {subnet}")
    return [
        (r.get("DestinationCidrBlock"), r.get("GatewayId"), r.get("NatGatewayId"), r["State"])
        for r in tables[0]["Routes"]
    ]


def check_subnets(ec2, vpc, transit, human, prefix):
    local = (f"{prefix}.0/24", "local", None, "active")
    if routes_for(ec2, vpc, human) != [local]:
        raise ValueError("guest route table must contain only the local VPC route")
    routes = routes_for(ec2, vpc, transit)
    nat_id = next((nat for _, _, nat, _ in routes if nat), None)
    if not nat_id or len(routes) != 2 or set(routes) != {local, ("0.0.0.0/0", None, nat_id, "active")}:
        raise ValueError("transit routes must be local and an active default route via NAT")
    (nat,) = ec2.describe_nat_gateways(NatGatewayIds=[nat_id])["NatGateways"]
    if (nat["NatGatewayId"], nat["VpcId"], nat["State"], nat["ConnectivityType"]) != (
        nat_id,
        vpc,
        "available",
        "public",
    ):
        raise ValueError("expected an available public NAT in the pilot VPC")

    expected = {transit: f"{prefix}.32/27", human: f"{prefix}.128/26", nat["SubnetId"]: f"{prefix}.0/28"}
    subnets = ec2.describe_subnets(SubnetIds=list(expected))["Subnets"]
    if len(expected) != 3 or {s["SubnetId"]: s["CidrBlock"] for s in subnets} != expected:
        raise ValueError("unexpected pilot subnet layout")
    if len({s["AvailabilityZone"] for s in subnets}) != 1:
        raise ValueError("pilot subnets must share one Availability Zone")
    for subnet in subnets:
        if (
            subnet["VpcId"] != vpc
            or subnet["MapPublicIpOnLaunch"]
            or subnet["AssignIpv6AddressOnCreation"]
            or any(
                a["Ipv6CidrBlockState"]["State"] != "disassociated"
                for a in subnet.get("Ipv6CidrBlockAssociationSet", [])
            )
        ):
            raise ValueError("expected IPv4-only pilot subnets without public IP assignment")


def private_group(nic):
    if (
        nic.get("Association")
        or nic.get("Ipv6Address")
        or nic.get("Ipv6Addresses")
        or nic.get("Ipv6Prefixes")
        or any(ip.get("Association") for ip in nic["PrivateIpAddresses"])
    ):
        raise ValueError(f"public or IPv6 address on {nic['NetworkInterfaceId']}")
    if len(nic["Groups"]) != 1:
        raise ValueError(f"expected one security group on {nic['NetworkInterfaceId']}")
    return nic["Groups"][0]["GroupId"]


def verify(sts, ec2, args):
    if sts.get_caller_identity()["Account"] != ACCOUNT or ec2.meta.region_name != REGION:
        raise ValueError("wrong account or region")
    ids = [args.controller, args.guard] + [s.instance for s in args.seat]
    if not 3 <= len(ids) <= MAX_SEATS + 2 or len(set(ids)) != len(ids) or any(not re.fullmatch(INSTANCE, i) for i in ids):
        raise ValueError("expected unique instance IDs and one to 59 guests")
    nodes = verify_ids(ec2, args)
    controller, guest = nodes[args.controller], nodes[args.seat[0].instance]
    vpc, transit, human = controller["VpcId"], controller["SubnetId"], guest["SubnetId"]
    prefix = controller["PrivateIpAddress"].rsplit(".", 1)[0]
    if not prefix.startswith("10."):
        raise ValueError("unexpected network prefix")

    groups, attachments = {}, {}
    for instance, node in nodes.items():
        if (
            len(node["NetworkInterfaces"]) != 1
            or node.get("SecondaryInterfaces")
            or node.get("PublicIpAddress")
            or node.get("Ipv6Address")
        ):
            raise ValueError(f"{instance} must have one private IPv4 interface")
        nic = node["NetworkInterfaces"][0]
        subnet = transit if instance in (args.controller, args.guard) else human
        if node["VpcId"] != vpc or node["SubnetId"] != subnet:
            raise ValueError(f"wrong VPC or subnet on {instance}")
        groups[instance] = private_group(nic)
        attachments[nic["NetworkInterfaceId"]] = (instance, groups[instance], subnet)

    relay, guard, managed = (groups[i] for i in ids[:3])
    if len({relay, guard, managed}) != 3 or any(groups[i] != managed for i in ids[2:]):
        raise ValueError("unexpected security group assignment")
    # Separate filters catch both pilot groups used elsewhere and unrelated groups in pilot subnets.
    for name, values in [("group-id", [relay, guard, managed]), ("subnet-id", [transit, human])]:
        remaining = attachments.copy()
        for nic in filtered(ec2, "describe_network_interfaces", "NetworkInterfaces", name, values):
            member = (nic.get("Attachment", {}).get("InstanceId"), private_group(nic), nic["SubnetId"])
            if remaining.pop(nic["NetworkInterfaceId"], None) != member:
                raise ValueError(f"unexpected interface in pilot {name} inventory")
        if remaining:
            raise ValueError(f"incomplete pilot {name} inventory")
    check_rules(ec2, relay, guard, managed)
    check_subnets(ec2, vpc, transit, human, prefix)

    return vpc


def check_dns(resolver, vpc):
    """Compare the dedicated VPC's effective DNS rules to the reviewed domain list."""

    def rows(op, field, **kwargs):
        pages = resolver.get_paginator(op).paginate(**kwargs)
        return [row for page in pages for row in page[field]]

    if resolver.get_firewall_config(ResourceId=vpc)["FirewallConfig"]["FirewallFailOpen"] != "DISABLED":
        raise ValueError("DNS firewall must fail closed")
    groups = rows("list_firewall_rule_group_associations", "FirewallRuleGroupAssociations", VpcId=vpc)
    if len(groups) != 1 or groups[0]["Status"] != "COMPLETE" or groups[0]["Priority"] != 101:
        raise ValueError("missing or unexpected DNS firewall association")
    rules = rows("list_firewall_rules", "FirewallRules", FirewallRuleGroupId=groups[0]["FirewallRuleGroupId"])
    if sorted((r["Priority"], r["Action"]) for r in rules) != [(100, "ALLOW"), (200, "BLOCK")]:
        raise ValueError("expected DNS allowlist followed by an enforcing block rule")
    if any(rule.get("Qtype") for rule in rules):
        raise ValueError("DNS policies must cover every query type")
    allow, block = sorted(rules, key=lambda r: r["Priority"])
    if (
        allow["FirewallDomainRedirectionAction"] != "TRUST_REDIRECTION_DOMAIN"
        or block["BlockResponse"] != "NXDOMAIN"
    ):
        raise ValueError("unexpected DNS redirection or block response")
    resources = yaml.load(Path(__file__).with_name("perimeter.yaml").read_text(), Loader=yaml.BaseLoader)[
        "Resources"
    ]
    for rule, name in [(allow, "DNSAllow"), (block, "DNSOther")]:
        domains = rows("list_firewall_domains", "Domains", FirewallDomainListId=rule["FirewallDomainListId"])
        expected = resources[name]["Properties"]["Domains"]
        if {d.removesuffix(".") for d in domains} != set(expected) or (
            name == "DNSOther" and expected != ["*"]
        ):
            raise ValueError(f"DNS domains differ from the reviewed {name} policy")
    associations = rows(
        "list_resolver_rule_associations",
        "ResolverRuleAssociations",
        Filters=[{"Name": "VPCId", "Values": [vpc]}],
    )
    if len(associations) != 1 or associations[0]["Status"] != "COMPLETE":
        raise ValueError("unexpected resolver rule associations")
    root = resolver.get_resolver_rule(ResolverRuleId=associations[0]["ResolverRuleId"])["ResolverRule"]
    if (
        root["RuleType"] != "RECURSIVE"
        or root["DomainName"] != "."
        or root.get("TargetIps")
        or root.get("ResolverEndpointId")
    ):
        raise ValueError("expected only the recursive root resolver")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--controller", required=True)
    parser.add_argument("--guard", required=True)
    parser.add_argument(
        "--seat", required=True, type=parse_seat, action="append", metavar="SLOT:ID:SIZE[:THROUGHPUT]"
    )
    args = parser.parse_args()

    import boto3
    from botocore.config import Config

    config = Config(region_name=REGION, ignore_configured_endpoint_urls=True)
    try:
        vpc = verify(boto3.client("sts", config=config), boto3.client("ec2", config=config), args)
        check_dns(boto3.client("route53resolver", config=config), vpc)
    except (ValueError, KeyError) as exc:
        raise SystemExit(f"Network verification failed: {exc}") from exc
    print(
        f"Verified EC2 network and DNS configuration for controller, guard and {len(args.seat)} guest(s) in {ACCOUNT}/{REGION}"
    )


if __name__ == "__main__":
    main()
