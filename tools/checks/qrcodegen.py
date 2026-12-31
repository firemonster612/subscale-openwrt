#!/usr/bin/env python3
"""Verify Nayuki's unmodified release files and optionally their source archive."""
from hashlib import sha256
from pathlib import Path
import sys
import tarfile

root = Path('third_party/qrcodegen')
version = dict(line.split(' ', 1) for line in (root / 'VERSION').read_text().splitlines())
archive = None
if len(sys.argv) == 2:
    path = Path(sys.argv[1])
    if sha256(path.read_bytes()).hexdigest() != version['sha256']:
        sys.exit(f'{path}: get the upstream release archive pinned by {root}/VERSION')
    archive = tarfile.open(path)
elif len(sys.argv) != 1:
    sys.exit('Usage: tools/dev python3 -I tools/checks/qrcodegen.py [release.tar.gz]')
entries = [line.split() for line in (root / 'SHA256SUMS').read_text().splitlines()]
for digest, name in entries:
    data = (root / name).read_bytes()
    if sha256(data).hexdigest() != digest:
        sys.exit(f'{root / name}: checksum mismatch; restore the unmodified release file')
    if archive and data != archive.extractfile(f'QR-Code-generator-{version["version"]}/c/{name}').read():
        sys.exit(f'{root / name}: restore this file from the verified release archive')
if {p.name for p in root.glob('qrcodegen.*')} != {name for _, name in entries}:
    sys.exit(f'{root}: restore the source file set listed in SHA256SUMS')
if (root / 'LICENSE').read_bytes() != (root / 'qrcodegen.c').read_bytes().split(b' */', 1)[0] + b' */\n':
    sys.exit(f'{root}/LICENSE: restore the upstream MIT license')
if archive:
    archive.close()
print(f'qrcodegen {version["version"]}: {len(entries)} unmodified upstream files verified')
