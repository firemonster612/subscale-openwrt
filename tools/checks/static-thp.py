#!/usr/bin/env python3
"""Check that a native static daemon starts without huge pages in its ELF segments."""

from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).parent))
from running_daemon import daemon_running


def check(binary):
    headers = subprocess.check_output(['readelf', '-lW', binary], text=True)
    segments = []
    for line in headers.splitlines():
        fields = line.split()
        if fields and fields[0] == 'LOAD':
            start = int(fields[2], 16)
            segments.append((start, start + int(fields[5], 16)))

    with tempfile.TemporaryDirectory() as directory:
        socket = Path(directory) / 'daemon.sock'
        with (Path(directory) / 'daemon.log').open('w+') as log:
            args = ["--statedir=" + directory, "--port=0"]
            env = os.environ | {"TS_LOGS_DIR": directory, "TS_NO_LOGS_NO_SUPPORT": "true"}
            with daemon_running(binary, args, socket, log, env=env) as daemon:
                smaps = Path(f"/proc/{daemon.pid}/smaps").read_text()

    checked = 0
    for mapping in re.split(r'(?m)^(?=[0-9a-f]+-[0-9a-f]+ )', smaps)[1:]:
        header = mapping.splitlines()[0]
        start, end = (int(address, 16) for address in header.split()[0].split('-'))
        if any(start < high and end > low for low, high in segments):
            huge = re.search(r'(?m)^AnonHugePages:\s+(\d+) kB$', mapping)
            if not huge or int(huge[1]):
                sys.exit(f'{binary}: {header}\n{huge[0] if huge else "missing AnonHugePages"}\n'
                         'Check the kernel smaps fields and the static entry point in src/app/thp_start.S.')
            checked += 1
    if not checked:
        sys.exit(f'{binary}: no ELF mappings found in smaps. Pass the native static daemon binary.')
    print(f'{binary}: no anonymous huge pages in {checked} ELF mappings')


policy = Path('/sys/kernel/mm/transparent_hugepage/enabled')
if not policy.exists() or '[always]' not in policy.read_text():
    print('Transparent huge pages policy is not always.')
    sys.exit(77)
check(sys.argv[1])
