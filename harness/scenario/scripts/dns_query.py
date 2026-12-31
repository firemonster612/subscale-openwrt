# Pack a DNS A query, with an optional EDNS UDP payload limit.
import struct


def dns_query(name, edns=0):
    labels = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    header = struct.pack("!6H", 0x1234, 0x100, 1, 0, 0, int(bool(edns)))
    question = labels + b"\0\0\1\0\1"
    opt = struct.pack("!BHHIH", 0, 41, edns, 0, 0) if edns else b""
    return header + question + opt
