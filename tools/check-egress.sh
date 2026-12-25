#!/bin/bash
# Disposable AL2023 trial only. Bootstrap must omit IAM and mask SSM and sshd.
set -euo pipefail
exec >/dev/console 2>/dev/null
log() { printf 'MISO_EGRESS %s\n' "$*"; }
failed=0
fail() { log "$1 FAIL"; failed=1; }

guard=${MISO_GUARD_IP-}
octet='(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])'
if [[ ! $guard =~ ^10\.$octet\.$octet\.52$ ]]; then
    log 'guard FAIL'
    exit 1
fi
proxy="http://$guard:3128"

# Ignore curlrc and ambient proxy exclusions. Require an actual CONNECT and
# verified HTTPS on every hop, including any artifact CDN redirects.
download() {
    local name=$1 url=$2 expected=${3:-200} result
    if result=$(curl -q -s --proxy "$proxy" --noproxy '' --proto '=https' --proto-redir '=https' \
        --location --max-redirs 5 --connect-timeout 7 --max-time 20 --output /dev/null \
        --write-out '%{http_connect} %{http_code}' "$url") && [[ $result == "200 $expected" ]]; then
        log "$name $expected"
    else
        fail "$name"
    fi
}

# Send a bare CONNECT directly to the guard. Never dial these destinations,
# follow redirects, or send an HTTP request or TLS handshake inside the tunnel.
denied() {
    local name=$1 target=$2 result
    if result=$(curl -q -s --proxy '' --http1.1 --request CONNECT --request-target "$target" \
        --header "Host: $target" --connect-timeout 3 --max-time 6 --output /dev/null \
        --write-out '%{http_code}' "$proxy/") && [[ $result == 403 ]]; then
        log "$name 403"
    else
        fail "$name"
    fi
}

denied unlisted example.com:443
denied private "${guard%.*}.36:443"
denied metadata 169.254.169.254:443
denied metadata_http 169.254.169.254:80

# Check the resolver with a positive control. A lookup timeout or an arbitrary
# connection error must not count as evidence that outbound traffic is blocked.
if github_ip=$(timeout 12 python3 -I - <<'PY'
import ipaddress
import socket
ip = socket.gethostbyname("api.github.com.")
if not ipaddress.ip_address(ip).is_global:
    raise SystemExit(1)
try:
    socket.getaddrinfo("example.com.", 443)
except socket.gaierror as err:
    if err.errno != socket.EAI_NONAME:
        raise
else:
    raise SystemExit(1)
print(ip)
PY
); then
    log 'dns DENIED'
else
    fail dns
    exit 1
fi
if timeout 8 python3 -I - "$github_ip" <<'PY'
import errno
import socket
import sys
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
    conn.settimeout(5)
    try:
        conn.connect((sys.argv[1], 443))
    except OSError as err:
        if not isinstance(err, socket.timeout) and err.errno not in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ETIMEDOUT):
            raise
    else:
        raise SystemExit(1)
PY
then
    log 'direct DENIED'
else
    fail direct
fi

download kubectl https://dl.k8s.io/release/v1.34.1/bin/linux/amd64/kubectl.sha256
download crates https://index.crates.io/config.json
download maven https://repo.maven.apache.org/maven2/org/apache/commons/commons-lang3/3.17.0/commons-lang3-3.17.0.pom
download nuget https://api.nuget.org/v3/index.json
download go https://proxy.golang.org/golang.org/x/text/@v/v0.22.0.info
download ruby https://rubygems.org/api/v1/gems/rake.json
download github https://api.github.com/
download npm https://registry.npmjs.org/-/ping
download docker https://registry-1.docker.io/v2/ 401
download vscode https://update.code.visualstudio.com/api/releases/stable

if (( failed )); then
    log FAILED
    exit 1
fi
log SUCCESS
