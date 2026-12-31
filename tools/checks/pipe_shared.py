#!/usr/bin/env python3
"""Keep the bulk pipeline's threads on copies: the ring and lane structs they share with the
loop, and every struct those embed, hold no pointer fields except a lane's own cipher and ring
and a train's buffer inside its own entry. A pointer into loop state would let a thread read
what the loop changes or frees without draining the pipeline (AGENTS.md, Rules)."""
from pathlib import Path
import re
import sys

# Each struct a pipeline thread reads or writes, with the header that defines it.
SHARED = {
    "pipe_lane": "src/pipe/pipe_ring.h",
    "pipe_train": "src/pipe/pipe_ring.h",
    "pipe_tx_entry": "src/pipe/pipe_ring.h",
    "pipe_tx_ring": "src/pipe/pipe_ring.h",
    "pipe_rx_entry": "src/pipe/pipe_ring.h",
    "pipe_rx_ring": "src/pipe/pipe_ring.h",
    "magic_pipe_target": "src/magic/magicsock.h",
    "wg_lease": "src/wg/wg_lease.h",
    "netaddr": "src/base/netaddr.h",
    "node_public": "src/base/key.h",
}
# The pipeline's own buffers, which threads may point at.
OWN = {("pipe_lane", "cipher"), ("pipe_lane", "ring"), ("pipe_train", "buf")}


def fields(header, name):
    text = re.sub(r"/\*.*?\*/|//[^\n]*", "", Path(header).read_text(), flags=re.S)
    body = re.search(r"\bstruct\s+%s\s*\{(.*?)\};" % name, text, flags=re.S)
    if not body:
        sys.exit(f"pipe-shared: {header}: struct {name} not found; update SHARED in {__file__}")
    return [d.strip() for d in body.group(1).split(";") if d.strip()]


def main():
    errors = []
    for name, header in SHARED.items():
        for decl in fields(header, name):
            embedded = re.match(r"(?:_Atomic\s+)?struct\s+(\w+)", decl)
            if embedded and embedded.group(1) not in SHARED:
                errors.append(f"pipe-shared: {header}: struct {name} embeds struct "
                              f"{embedded.group(1)}, which no thread may share; copy the values "
                              f"it needs, or add a pointer-free struct to SHARED")
            for field in re.findall(r"\*\s*(?:const\s+)?(\w+)", decl):
                if (name, field) not in OWN:
                    errors.append(f"pipe-shared: {header}: struct {name} field {field} is a "
                                  f"pointer; give the thread a copy (a key, an address, a peer's "
                                  f"public key) and look loop state up on the loop")
    for error in errors:
        print(error, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
