import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import verify_network as audit


class Network(unittest.TestCase):
    def setUp(self):
        self.sts, self.ec2 = Mock(), Mock()
        self.sts.get_caller_identity.return_value = {"Account": audit.ACCOUNT}
        self.ec2.meta.region_name = audit.REGION
        self.nodes, self.interfaces = [], []
        for i, (role, group, subnet, octet) in enumerate(
            [
                ("controller", "relay", "transit", 36),
                ("guard", "proxy", "transit", 52),
                ("managed", "guest", "human", 132),
                ("managed", "guest", "human", 133),
            ]
        ):
            instance = f"i-{i:017d}"
            nic = {
                "NetworkInterfaceId": f"eni-{i}",
                "SubnetId": subnet,
                "Groups": [{"GroupId": group}],
                "PrivateIpAddresses": [{"PrivateIpAddress": f"10.12.13.{octet}"}],
            }
            self.interfaces.append(dict(nic, Attachment={"InstanceId": instance}))
            tags = {"Project": "miso-workstations", "MisoWorkstation": role, "MisoSlot": f"slot{i}"}
            self.nodes.append(
                {
                    "InstanceId": instance,
                    "InstanceType": "m6a.2xlarge",
                    "VpcId": "pilot",
                    "SubnetId": subnet,
                    "PrivateIpAddress": f"10.12.13.{octet}",
                    "NetworkInterfaces": [nic],
                    "Tags": [{"Key": k, "Value": v} for k, v in tags.items()],
                    "RootDeviceName": "root",
                    "BlockDeviceMappings": [{"DeviceName": "root", "Ebs": {"VolumeId": "vol"}}],
                }
            )
        self.args = SimpleNamespace(
            controller=self.nodes[0]["InstanceId"],
            guard=self.nodes[1]["InstanceId"],
            seat=[audit.parse_seat(f"slot{i}:i-{i:017d}:standard") for i in (2, 3)],
        )
        self.ec2.describe_instances.return_value = {"Reservations": [{"Instances": self.nodes}]}
        self.ec2.describe_volumes.return_value = {
            "Volumes": [{"Throughput": 125, "Size": 500, "VolumeType": "gp3"}]
        }
        self.subnets = [
            {
                "SubnetId": name,
                "CidrBlock": f"10.12.13.{cidr}",
                "VpcId": "pilot",
                "MapPublicIpOnLaunch": False,
                "AvailabilityZone": "us-east-2a",
                "AssignIpv6AddressOnCreation": False,
            }
            for name, cidr in [("transit", "32/27"), ("human", "128/26"), ("nat", "0/28")]
        ]
        self.ec2.describe_subnets.return_value = {"Subnets": self.subnets}
        self.table = {
            "VpcId": "pilot",
            "Associations": [{"SubnetId": "human", "AssociationState": {"State": "associated"}}],
            "Routes": [{"DestinationCidrBlock": "10.12.13.0/24", "GatewayId": "local", "State": "active"}],
        }
        self.nat = {
            "NatGatewayId": "nat-1",
            "State": "available",
            "VpcId": "pilot",
            "SubnetId": "nat",
            "ConnectivityType": "public",
        }
        self.ec2.describe_nat_gateways.return_value = {"NatGateways": [self.nat]}
        self.default = {"DestinationCidrBlock": "0.0.0.0/0", "NatGatewayId": "nat-1", "State": "active"}
        self.transit = {
            "VpcId": "pilot",
            "Associations": [{"SubnetId": "transit", "AssociationState": {"State": "associated"}}],
            "Routes": [self.default, *self.table["Routes"]],
        }
        self.rules = []
        for source, dest, port in [
            ("relay", "guest", 22),
            ("relay", "guest", 9443),
            ("guest", "proxy", 3128),
        ]:
            for group, peer, out in [(source, dest, True), (dest, source, False)]:
                self.rules.append(
                    {
                        "GroupId": group,
                        "IsEgress": out,
                        "IpProtocol": "tcp",
                        "FromPort": port,
                        "ToPort": port,
                        "ReferencedGroupInfo": {"GroupId": peer},
                    }
                )
        for group in ("relay", "proxy"):
            self.rules.append(
                {
                    "GroupId": group,
                    "IsEgress": True,
                    "IpProtocol": "tcp",
                    "FromPort": 443,
                    "ToPort": 443,
                    "CidrIpv4": "0.0.0.0/0",
                }
            )

        def paginator(operation):
            key, rows = {
                "describe_network_interfaces": ("NetworkInterfaces", self.interfaces),
                "describe_security_group_rules": ("SecurityGroupRules", self.rules),
                "describe_route_tables": ("RouteTables", [self.table]),
            }[operation]

            def pages(Filters):
                (selector,) = Filters
                name, values = selector["Name"], selector["Values"]
                result = rows
                if key == "RouteTables":
                    self.assertEqual(name, "association.subnet-id")
                    result = [{"transit": self.transit, "human": self.table}[values[0]]]
                elif key == "NetworkInterfaces" and name == "subnet-id":
                    self.assertEqual(values, ["transit", "human"])
                    result = [r for r in rows if r["SubnetId"] in values]
                else:
                    self.assertEqual(Filters, [{"Name": "group-id", "Values": ["relay", "proxy", "guest"]}])
                    if key == "NetworkInterfaces":
                        result = [r for r in rows if r["Groups"][0]["GroupId"] in values]
                return [{key: result[:2]}, {key: result[2:]}]

            return SimpleNamespace(paginate=pages)

        self.ec2.get_paginator.side_effect = paginator

    def verify(self):
        audit.verify(self.sts, self.ec2, self.args)

    def test_pilot(self):
        self.verify()

    def test_wrong_target(self):
        self.sts.get_caller_identity.return_value = {"Account": "wrong"}
        with self.assertRaisesRegex(ValueError, "account"):
            self.verify()
        self.sts.get_caller_identity.return_value = {"Account": audit.ACCOUNT}
        self.ec2.meta.region_name = "us-east-1"
        with self.assertRaisesRegex(ValueError, "region"):
            self.verify()
        self.ec2.describe_instances.assert_not_called()

    def test_wrong_role(self):
        self.nodes[0]["Tags"][1]["Value"] = "managed"
        with self.assertRaisesRegex(ValueError, "tags"):
            self.verify()

    def test_public_or_extra_interfaces(self):
        node = self.nodes[-1]
        nic = node["NetworkInterfaces"][0]
        for obj, key, value in [
            (node, "PublicIpAddress", "203.0.113.1"),
            (node, "NetworkInterfaces", [nic, nic]),
            (nic, "Association", {"PublicIp": "203.0.113.1"}),
            (nic, "Ipv6Addresses", [{}]),
            (nic, "PrivateIpAddresses", [{}, {"Association": {"PublicIp": "203.0.113.1"}}]),
            (nic, "Groups", nic["Groups"] + [{"GroupId": "extra"}]),
            (self.subnets[0], "AssignIpv6AddressOnCreation", True),
            (self.subnets[1], "MapPublicIpOnLaunch", True),
        ]:
            with self.subTest(key), patch.dict(obj, {key: value}), self.assertRaises(ValueError):
                self.verify()

    def test_untagged_relay_group_member_on_later_page(self):
        self.interfaces.append(
            dict(
                self.interfaces[0],
                NetworkInterfaceId="extra",
                SubnetId="elsewhere",
                Attachment={"InstanceId": "other"},
            )
        )
        with self.assertRaisesRegex(ValueError, "unexpected interface"):
            self.verify()

    def test_unrelated_group_in_pilot_subnet(self):
        extra = dict(self.interfaces[0], NetworkInterfaceId="extra", Groups=[{"GroupId": "other"}])
        self.interfaces.append(extra)
        for subnet in ("transit", "human"):
            extra["SubnetId"] = subnet
            with self.subTest(subnet), self.assertRaisesRegex(ValueError, "unexpected interface"):
                self.verify()

    def test_changed_rules(self):
        for index, changes in [
            (1, {"ReferencedGroupInfo": {"GroupId": "proxy"}}),
            (1, {"ToPort": 23}),
            (3, {"IpProtocol": "udp"}),
            (4, {"ReferencedGroupInfo": {"GroupId": "relay"}}),
            (6, {"IsEgress": False}),
        ]:
            with self.subTest(changes), patch.dict(self.rules[index], changes), self.assertRaises(ValueError):
                self.verify()
        self.rules.append(dict(self.rules[-1], GroupId="guest"))
        with self.assertRaisesRegex(ValueError, "unexpected security group rule"):
            self.verify()
        self.rules.pop()
        self.rules.pop(1)
        with self.assertRaisesRegex(ValueError, "missing security group"):
            self.verify()

    def test_guest_routes(self):
        with (
            patch.dict(self.table, Associations=[{"Main": True}]),
            self.assertRaisesRegex(ValueError, "explicit"),
        ):
            self.verify()
        self.table["Routes"].append(
            {"DestinationCidrBlock": "0.0.0.0/0", "NatGatewayId": "nat", "State": "active"}
        )
        with self.assertRaisesRegex(ValueError, "local VPC route"):
            self.verify()

    def test_transit_and_nat(self):
        for obj, changes in [
            (self.transit, {"Associations": []}),
            (self.transit, {"Routes": self.table["Routes"]}),
            (self.default, {"State": "blackhole"}),
            (self.default, {"NatGatewayId": None, "GatewayId": "igw-1"}),
            (self.nat, {"VpcId": "other"}),
            (self.nat, {"State": "failed"}),
            (self.nat, {"ConnectivityType": "private"}),
            (self.subnets[0], {"AvailabilityZone": "us-east-2b"}),
        ]:
            with self.subTest(changes), patch.dict(obj, changes), self.assertRaises(ValueError):
                self.verify()

    def test_ipv6_history(self):
        state = {"State": "disassociated"}
        self.subnets[1]["Ipv6CidrBlockAssociationSet"] = [{"Ipv6CidrBlockState": state}]
        self.verify()
        state["State"] = "disassociating"
        with self.assertRaisesRegex(ValueError, "IPv4-only"):
            self.verify()


class DNS(unittest.TestCase):
    def setUp(self):
        self.resolver = Mock()
        self.config = {"FirewallFailOpen": "DISABLED"}
        self.resolver.get_firewall_config.return_value = {"FirewallConfig": self.config}
        self.root = {"RuleType": "RECURSIVE", "DomainName": "."}
        self.resolver.get_resolver_rule.return_value = {"ResolverRule": self.root}
        self.binding = {"Priority": 101, "Status": "COMPLETE", "FirewallRuleGroupId": "g"}
        self.allow = {
            "Priority": 100,
            "Action": "ALLOW",
            "FirewallDomainListId": "allow",
            "FirewallDomainRedirectionAction": "TRUST_REDIRECTION_DOMAIN",
        }
        self.block = {
            "Priority": 200,
            "Action": "BLOCK",
            "FirewallDomainListId": "block",
            "BlockResponse": "NXDOMAIN",
        }
        self.domains = audit.yaml.load(
            audit.Path(audit.__file__).with_name("perimeter.yaml").read_text(), Loader=audit.yaml.BaseLoader
        )["Resources"]["DNSAllow"]["Properties"]["Domains"]
        self.pages = {
            "list_firewall_rule_group_associations": [{"FirewallRuleGroupAssociations": [self.binding]}],
            "list_firewall_rules": [{"FirewallRules": [self.block, self.allow]}],
            "list_resolver_rule_associations": [
                {"ResolverRuleAssociations": [{"Status": "COMPLETE", "ResolverRuleId": "root"}]}
            ],
        }

        def paginate(op, **kwargs):
            if op == "list_firewall_domains":
                if kwargs["FirewallDomainListId"] == "block":
                    return [{"Domains": ["*."]}]
                return [{"Domains": [v + "." for v in self.domains[:-1]]}, {"Domains": [self.domains[-1]]}]
            return self.pages[op]

        self.resolver.get_paginator.side_effect = lambda op: SimpleNamespace(
            paginate=lambda **kwargs: paginate(op, **kwargs)
        )

    def test_enforced(self):
        audit.check_dns(self.resolver, "vpc")

    def test_unsafe_dns(self):
        for obj, changes in [
            (self.config, {"FirewallFailOpen": "ENABLED"}),
            (self.binding, {"Status": "UPDATING"}),
            (self.allow, {"Qtype": "TXT"}),
            (self.block, {"Qtype": "A"}),
            (self.block, {"Action": "ALERT"}),
            (self.block, {"BlockResponse": "NODATA"}),
            (self.root, {"RuleType": "FORWARD"}),
            (self.pages, {"list_firewall_rule_group_associations": []}),
        ]:
            with self.subTest(changes), patch.dict(obj, changes), self.assertRaises(ValueError):
                audit.check_dns(self.resolver, "vpc")
        self.domains.append("unreviewed.example")
        with self.assertRaisesRegex(ValueError, "domains differ"):
            audit.check_dns(self.resolver, "vpc")


if __name__ == "__main__":
    unittest.main()
