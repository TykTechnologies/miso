#!/usr/bin/python3
"""One-use provisioning. No secret values in process arguments or logs."""
import base64
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.request

ROOT = Path("/etc/miso-guest")
SSH = Path("/etc/ssh")
ACCOUNT = "123456789012"
REGION = "us-east-2"


def require(ok):
    if not ok:
        raise ValueError("enrollment validation failed")


def verify_assignment(env, meta):
    slot = env["MISO_SLOT"]
    generation = env["MISO_GENERATION"]
    require(all(re.fullmatch("[a-z0-9][a-z0-9-]{0,23}", v) for v in [slot, generation]))
    require(meta["accountId"] == ACCOUNT and meta["region"] == REGION == env["MISO_REGION"])
    require(re.fullmatch("i-[a-f0-9]{17}", meta["instanceId"]))
    local = ipaddress.IPv4Address(meta["privateIp"])
    controller = ipaddress.IPv4Address(env["MISO_CONTROLLER_IP"])
    require(local == ipaddress.IPv4Address(env["MISO_PRIVATE_IP"]) and local.is_private)
    network = ipaddress.ip_network(f"{local}/24", strict=False)
    require(local.packed[0] == 10 and 132 <= local.packed[3] <= 190)
    require(controller in network and controller.packed[3] == 36)
    arn = env["MISO_ENROLLMENT_ARN"]
    prefix = f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:miso-workstations/{slot}/{generation}/bootstrap-"
    require(re.fullmatch(re.escape(prefix) + "[A-Za-z0-9]{6}", arn))
    return {"generation": generation, "instance_id": meta["instanceId"],
            "listen_ip": str(local), "controller_ip": str(controller), "region": REGION,
            "network_cidr": str(network), "auto": False}


def identity():
    http = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    url = "http://169.254.169.254/latest/"
    request = urllib.request.Request(url + "api/token", method="PUT",
                                     headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"})
    with http.open(request, timeout=5) as response:
        token = response.read().decode()
    doc = urllib.request.Request(url + "dynamic/instance-identity/document",
                                 headers={"X-aws-ec2-metadata-token": token})
    with http.open(doc, timeout=5) as response:
        return json.load(response)


def secret(arn):
    return subprocess.run(["/usr/bin/aws", "secretsmanager", "get-secret-value",
        "--secret-id", arn, "--region", REGION, "--output", "json", "--no-cli-pager"],
        timeout=40, capture_output=True)


def write(path, data, mode=0o600):
    with path.open("wb") as f:
        os.fchmod(f.fileno(), mode)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, timeout=15,
                          stdin=subprocess.DEVNULL).stdout


def install(conf, materials, hostname, arn):
    require(isinstance(materials.get("auto", False), bool))
    conf["auto"] = materials.get("auto", False)
    relay = conf["controller_ip"]
    require(materials["controller_ip"] == relay)
    pub = materials["ssh_public_key"].strip()
    require(re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+(?: [^\r\n]+)?", pub))
    key = " ".join(pub.split()[:2])
    write(ROOT / "authorized_keys", f'from="{relay}" {key}\n'.encode(), 0o644)
    run("ssh-keygen", "-lf", ROOT / "authorized_keys")
    for field, path in [("controller_ca_pem", ROOT / "controller-ca.crt"),
                        ("server_cert_pem", ROOT / "server.crt"),
                        ("server_key_pem", ROOT / "server.key"),
                        ("ssh_host_private_key", SSH / "ssh_host_ed25519_key")]:
        data = base64.b64decode(materials[field], validate=True)
        require(data.startswith(b"-----BEGIN "))
        write(path, data)
    hostkey = run("ssh-keygen", "-y", "-P", "", "-f", SSH / "ssh_host_ed25519_key")
    require(hostkey.startswith(b"ssh-ed25519 ") and not hostkey.startswith(key.encode()))
    write(SSH / "ssh_host_ed25519_key.pub", hostkey, 0o644)
    expected = f"DNS:{hostname}.internal".encode()
    sans = run("openssl", "x509", "-in", ROOT / "server.crt", "-noout", "-ext", "subjectAltName")
    run("openssl", "x509", "-in", ROOT / "server.crt", "-noout", "-checkend", "0")
    require(expected in re.split(b"[,\\s]+", sans))
    require(run("openssl", "x509", "-in", ROOT / "server.crt", "-pubkey", "-noout")
            == run("openssl", "pkey", "-in", ROOT / "server.key", "-pubout"))
    run("openssl", "x509", "-in", ROOT / "controller-ca.crt", "-noout", "-checkend", "0")
    write(SSH / "sshd_config.d/01-miso-listen.conf",
          f"ListenAddress {conf['listen_ip']}\nHostKey /etc/ssh/ssh_host_ed25519_key\n".encode())
    effective = run("/usr/sbin/sshd", "-T").decode().splitlines()
    for required in ["authorizedkeysfile /etc/miso-guest/authorized_keys", "authenticationmethods publickey",
                     "usepam yes", "permitrootlogin no", "passwordauthentication no", "allowusers dev",
                     "authorizedkeyscommand none", "allowagentforwarding no"]:
        require(required in effective)
    require([s for s in effective if s.startswith("listenaddress ")] == ["listenaddress " + conf["listen_ip"] + ":22"])
    write(ROOT / "enrollment.arn", arn.encode())
    write(ROOT / "config.json", json.dumps(conf).encode())


def main():
    os.umask(0o077)
    require(os.getuid() == 0)
    if sys.argv[1:] == ["admit"]:
        arn = (ROOT / "enrollment.arn").read_text()
        result = secret(arn)
        require(result.returncode != 0 and b"(AccessDeniedException)" in result.stderr)
        run("systemctl", "is-active", "miso-guest.service")
        run("/usr/sbin/sshd", "-t")
        try:
            run("systemctl", "unmask", "sshd.service")
            run("systemctl", "enable", "--now", "sshd.service")
            run("systemctl", "is-active", "sshd.service")
            (ROOT / "enrollment.arn").unlink()
        except Exception:
            run("systemctl", "mask", "--now", "sshd.service")
            raise
        print("MISO_SSH_ADMITTED")
        return
    require(not sys.argv[1:] and not (ROOT / "config.json").exists())
    conf = verify_assignment(os.environ, identity())
    arn = os.environ["MISO_ENROLLMENT_ARN"]
    for _ in range(30):
        result = secret(arn)
        if result.returncode == 0:
            break
        time.sleep(5)
    else:
        raise RuntimeError("failed to read bootstrap secret")
    materials = json.loads(json.loads(result.stdout)["SecretString"])
    install(conf, materials, os.environ["MISO_SLOT"] + "-" + conf["generation"], arn)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Captured subprocess output and key parsing details are sensitive.
        sys.exit("Miso workstation enrollment not ready: " + type(exc).__name__)
