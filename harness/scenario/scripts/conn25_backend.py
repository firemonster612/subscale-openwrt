"""Echo data over TCP and UDP on both conn25 backend addresses."""

import selectors
import socket

with selectors.DefaultSelector() as selector:
    port = 0
    addresses = [
        (socket.AF_INET, "192.0.2.90", b"backend:"),
        (socket.AF_INET, "192.0.2.91", b"replacement:"),
        (socket.AF_INET6, "2001:db8::90", b"backend:"),
    ]
    for family, address, label in addresses:
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            listener = socket.socket(family, kind)
            listener.bind((address, port))
            port = listener.getsockname()[1]
            if kind == socket.SOCK_STREAM:
                listener.listen()
            selector.register(listener, selectors.EVENT_READ, label)

    print(port, flush=True)
    while True:
        for key, _ in selector.select():
            listener = key.fileobj
            if listener.type == socket.SOCK_DGRAM:
                data, peer = listener.recvfrom(64)
                listener.sendto(key.data + data, peer)
            else:
                conn, _ = listener.accept()
                with conn:
                    conn.sendall(key.data + conn.recv(64))
