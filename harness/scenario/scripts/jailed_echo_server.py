# Listen for TCP and UDP traffic from jailed peers.
import selectors, socket
sel = selectors.DefaultSelector()
for kind, port in [(socket.SOCK_STREAM, 41443), (socket.SOCK_DGRAM, 41444)]:
    s = socket.socket(socket.AF_INET, kind)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('0.0.0.0', port))
    if kind == socket.SOCK_STREAM:
        s.listen()
    sel.register(s, selectors.EVENT_READ, kind)
while True:
    for event, _ in sel.select():
        s = event.fileobj
        if event.data == socket.SOCK_DGRAM:
            data, addr = s.recvfrom(1024)
            s.sendto(data, addr)
        else:
            conn, _ = s.accept()
            with conn:
                conn.settimeout(2)
                conn.sendall(conn.recv(1024))
