#!/usr/bin/env python3
"""An omitted UDP transport must not own a UDP transport socket, even on startup.

Transport sockets are bound and unconnected. A connected socket (a remote address
set, such as a DNS lookup to the host resolver on port 53) is a client exchange that
the reference makes too, so it does not count."""
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).parent))
from running_daemon import daemon_running

for binary in sys.argv[1:]:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / 'daemon.sock'
        with (Path(directory) / 'daemon.log').open('wb') as log:
            with daemon_running(binary, ["--port=41641"], path, log) as daemon:
                inodes = set()
                for fd in Path(f'/proc/{daemon.pid}/fd').iterdir():
                    try:
                        inodes.add(os.readlink(fd))
                    except FileNotFoundError:
                        pass
                for protocol in ('udp', 'udp6'):
                    for row in Path(f'/proc/{daemon.pid}/net/{protocol}').read_text().splitlines()[1:]:
                        fields = row.split()
                        inode, remote = fields[9], fields[2]
                        if remote.split(':')[-1] != '0000':
                            continue
                        if f'socket:[{inode}]' in inodes:
                            sys.exit(f'{binary}: owns {protocol} socket: {row}\n'
                                     'Guard transport socket setup with the udptransport omit tag.')
    print(f'{binary}: no UDP transport sockets')
