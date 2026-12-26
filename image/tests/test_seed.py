"""Offline checks for the image-only cache and first-boot path."""
from pathlib import Path
import subprocess
import tempfile
import unittest

IMAGE = Path(__file__).resolve().parents[1]


class SeedTests(unittest.TestCase):
    def test_offline_first_boot_checks_every_image_without_running_it(self):
        # Use the real verify script and a recording Docker stub, no local daemon.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            names = [line.split("@")[0] for line in (IMAGE / "images.lock").read_text().splitlines()]
            (root / "images.lock").write_bytes((IMAGE / "images.lock").read_bytes())
            ids = "".join("sha256:%064x amd64\n" % i for i in range(len(names)))
            (root / "image-ids").write_text(ids)
            source = (IMAGE / "verify.sh").read_text().replace("/opt/miso/", "./")
            docker = """
docker() {
    echo "$*" >> calls
    case "$*" in
        "image inspect "*) cat local-ids ;;
        "info "*) echo 'overlay2 /data/docker' ;;
        "ps -aq") test ! -e stale || echo old-container ;;
        "volume ls -q") test ! -e volume || echo old-volume ;;
        *) return 1 ;;
    esac
}
"""
            def run():
                (root / "calls").write_text("")
                return subprocess.run(["bash", "-c", docker + source, "verify.sh", "images"],
                                      cwd=root, text=True, capture_output=True)

            (root / "local-ids").write_text(ids)
            result = run()
            self.assertEqual(result.returncode, 0, result.stderr)
            calls = (root / "calls").read_text().splitlines()
            self.assertEqual(len(calls), 4)
            self.assertTrue(calls[0].endswith(" " + " ".join(names)))
            for stale in ("stale", "volume"):
                (root / stale).touch()
                self.assertNotEqual(run().returncode, 0)
                (root / stale).unlink()
            for wrong in ("", ids.replace("amd64", "arm64"), ids.split("\n", 1)[1], ids + ids):
                (root / "local-ids").write_text(wrong)
                self.assertNotEqual(run().returncode, 0)

    def test_simple_boot_and_private_seed(self):
        build = (IMAGE / "build.sh").read_text()
        boot = (IMAGE / "first-boot.sh").read_text()
        seal = (IMAGE / "seal.sh").read_text()
        for script in (build, boot, seal):
            subprocess.run(["bash", "-n"], input=script, text=True, check=True)
        self.assertLess(build.index("systemctl stop docker.socket"), build.index("cp -a /var/lib/docker"))
        self.assertEqual([line.split()[2] for line in build.splitlines() if line.startswith("cp -a /var/lib/docker")],
                         ["/var/lib/docker/image/overlay2", "/var/lib/docker/overlay2"])
        self.assertLess(build.index("cp -a /var/lib/docker"), build.index("miso-verify containers"))
        self.assertIn("seed.sha256", seal)
        self.assertIn("/data none bind,nodev,nosuid", boot)
        self.assertNotIn("docker load", boot)
        self.assertNotIn("mkfs.", boot)
        self.assertLess(boot.index("miso-verify images"), boot.index("/usr/local/sbin/miso-enroll"))
        self.assertNotIn("MISO_DATA_VOLUME_ID", boot)
        self.assertLess(boot.index("mount /data"), boot.index("systemctl enable --now docker.service"))


if __name__ == "__main__":
    unittest.main()
