#!/usr/bin/env python3
"""Generate the daemon's --help text from the pinned reference."""
import argparse
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).parent))
from zstd_frame import compress

OUTPUT = Path('src/app/daemon_usage.inc')
BYTES_PER_LINE = 20
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--check', action='store_true')
args = parser.parse_args()

ref = '/opt/ref/tailscaled'
stderr = subprocess.run([ref, '--help'], capture_output=True, check=True).stderr
heading, text = stderr.split(b'\n', 1)
assert heading == f'Usage of {ref}:'.encode(), heading
frame = compress(text)
lines = [''.join(f'\\{b:03o}' for b in frame[i:i + BYTES_PER_LINE])
         for i in range(0, len(frame), BYTES_PER_LINE)]
updated = ('/* flag.PrintDefaults for tailscaled, verbatim after "Usage of <argv0>:", as a zstd frame.\n'
           ' * Generated from the reference by tools/daemon-usage.py: run `tools/dev make daemon-usage`. */\n'
           'static const uint8_t usage[] =\n'
           + '\n'.join(f'    "{line}"' for line in lines) + ';\n')
changed = not OUTPUT.exists() or OUTPUT.read_bytes() != updated.encode()
if args.check:
    if changed:
        raise SystemExit(f'{OUTPUT} is stale; run tools/dev make daemon-usage')
elif changed:
    OUTPUT.write_text(updated)
print(f'daemon usage: {len(text)} bytes of text, {len(frame)} compressed, '
      f'{"updated" if changed else "unchanged"}')
