#!/usr/bin/env python3
"""Build and test a deterministic private S3 input. No implicit upload."""

import gzip
import hashlib
import io
import os
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

out = Path(sys.argv[1]).absolute()
os.chdir(Path(__file__).parent)
subprocess.run(["go", "test", "-race", "."], check=True, stdout=sys.stderr)
with tempfile.TemporaryDirectory() as tmp:
    binary = Path(tmp) / "guard"
    subprocess.run(
        ["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", binary, "."],
        check=True,
        env=dict(os.environ, CGO_ENABLED="0", GOOS="linux", GOARCH="amd64"),
    )
    with (
        out.open("xb") as stream,
        gzip.GzipFile(fileobj=stream, filename="", mode="wb", mtime=0) as data,
        tarfile.open(fileobj=data, mode="w") as tar,
    ):
        for path, mode in [(binary, 0o755), (Path("services.txt"), 0o644)]:
            content = path.read_bytes()
            meta = tarfile.TarInfo(path.name)
            meta.mode = mode
            meta.size = len(content)
            tar.addfile(meta, io.BytesIO(content))
print(hashlib.sha256(out.read_bytes()).hexdigest())
