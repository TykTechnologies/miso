import unittest
from copy import deepcopy

from verify_trial import check_host


class TrialTests(unittest.TestCase):
    def test_launch_constraints(self):
        nic = {"PrivateIpAddresses": [{"PrivateIpAddress": "10.0.0.5"}]}
        host = {
            "ImageId": "ami-a",
            "HibernationOptions": {"Configured": True},
            "State": {"Name": "running"},
            "NetworkInterfaces": [nic],
            "MetadataOptions": {"HttpTokens": "required"},
        }
        check_host(host, "ami-a")
        for override in [
            {"ImageId": "ami-b"},
            {"HibernationOptions": {}},
            {"State": {"Name": "stopped"}},
            {"MetadataOptions": {"HttpTokens": "optional"}},
            {"KeyName": "owner"},
            {"PublicIpAddress": "192.0.2.1"},
            {"NetworkInterfaces": []},
            {"NetworkInterfaces": [nic, nic]},
            {"NetworkInterfaces": [dict(nic, Association={"PublicIp": "192.0.2.1"})]},
            {
                "NetworkInterfaces": [
                    dict(nic, Ipv6Addresses=[{"Ipv6Address": "2001:db8::1"}])
                ]
            },
        ]:
            with self.subTest(override=override), self.assertRaises(ValueError):
                check_host({**host, **override}, "ami-a")
        secondary = deepcopy(host)
        secondary["NetworkInterfaces"][0]["PrivateIpAddresses"].append(
            {"Association": {"PublicIp": "192.0.2.2"}}
        )
        with self.assertRaises(ValueError):
            check_host(secondary, "ami-a")
