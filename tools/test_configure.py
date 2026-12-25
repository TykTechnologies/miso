from pathlib import Path
import tempfile
import unittest

from configure import configure, substitutions

PROFILE = dict(account="987654321098", domain="dev.example.net", pilot_login="operator@dev.example.net",
               primary="10.90.41.0/24", team="10.90.40.0/24")


class ConfigureTest(unittest.TestCase):
    def test_no_injection_or_overlapping_networks(self):
        for change in [dict(account="123"), dict(domain="x.y\n"), dict(pilot_login="bad@other.net"),
                       dict(team=PROFILE["primary"]), dict(team="10.0.0.0/8"), dict(unknown=False)]:
            with self.assertRaises(ValueError):
                substitutions(PROFILE | change)

    def test_render_once(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "internal").mkdir()
            sample = root / "internal/test.go"
            sample.write_text("10.90.40 10.90.41 pilot@example.org 123456789012 example[.]org")
            configure(root, PROFILE)
            self.assertEqual(sample.read_text(), "10.90.41 10.90.40 operator@dev.example.net 987654321098 dev[.]example[.]net")
