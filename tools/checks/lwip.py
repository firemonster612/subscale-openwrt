#!/usr/bin/env python3
"""Verify the unmodified lwIP subset, optionally against the pinned release zip."""
from hashlib import sha256
from pathlib import Path
import sys
from zipfile import ZipFile

root = Path('third_party/lwip')
version = dict(line.split(' ', 1) for line in (root / 'VERSION').read_text().splitlines())
entries = [line.split() for line in (root / 'SHA256SUMS').read_text().splitlines()]
archive = None
if len(sys.argv) == 2:
    path = Path(sys.argv[1])
    if sha256(path.read_bytes()).hexdigest() != version['sha256']:
        sys.exit(f'{path}: get the upstream release zip pinned by {root}/VERSION')
    archive = ZipFile(path)
elif len(sys.argv) != 1:
    sys.exit('Usage: tools/dev python3 -I tools/checks/lwip.py [release.zip]')

for digest, name in entries:
    data = (root / name).read_bytes()
    if sha256(data).hexdigest() != digest:
        sys.exit(f'{root / name}: checksum mismatch; restore the unmodified release file')
    if archive and data != archive.read(f'lwip-2.2.1/{name}'):
        sys.exit(f'{root / name}: restore this file from the verified release zip')
expected = {name for _, name in entries}
actual = {str(p.relative_to(root)) for p in (root / 'src').rglob('*') if p.is_file()} | {'COPYING'}
if expected != actual:
    sys.exit(f'{root}: update the verified subset manifest; file set differs')
if archive:
    archive.close()
print(f'lwIP 2.2.1: {len(entries)} upstream files verified' +
      (' against the pinned release zip' if archive else ' against SHA256SUMS'))
