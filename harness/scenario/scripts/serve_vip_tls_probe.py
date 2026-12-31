"""Verify the public TLS and HTTP behavior of a service VIP."""

import http.client
import ipaddress
import socket
import ssl
import sys

addr, root, mode = sys.argv[1:4]
service = 'db.tail.test'
tcp_name = 'tcp.tail.test'
unknown = 'unknown.tail.test'
trusted = ssl.create_default_context(cafile=root)


def dial(port, name, context, **options):
    return context.wrap_socket(socket.create_connection((addr, port), timeout=2),
                               server_hostname=name, **options)


def request(name, path, expected, session=None):
    with dial(443, name, trusted, session=session) as conn:
        assert conn.selected_alpn_protocol() == 'http/1.1'
        assert not conn.session_reused
        assert conn.getpeercert()['subjectAltName'] == (('DNS', name),)
        with http.client.HTTPResponse(conn) as response:
            conn.sendall(f'GET {path} HTTP/1.1\r\nHost: unrelated.invalid\r\nConnection: close\r\n\r\n'.encode())
            response.begin()
            assert (response.status, response.read()) == expected
        return conn.session


if mode == 'cold':
    trusted.set_alpn_protocols(['http/1.1'])
    with dial(443, service, trusted, do_handshake_on_connect=False) as https, \
         dial(8444, tcp_name, trusted, do_handshake_on_connect=False) as tcp:
        for conn in (https, tcp):
            conn.setblocking(False)
            try:
                conn.do_handshake()
            except ssl.SSLWantReadError:
                pass
            else:
                raise AssertionError('certificate available before release')
        print('sent both ClientHellos', flush=True)
        for conn, name in ((https, service), (tcp, tcp_name)):
            conn.settimeout(20)
            conn.do_handshake()
            assert conn.getpeercert()['subjectAltName'] == (('DNS', name),)
    print('both cold handshakes completed without reconnecting')
elif mode == 'tcp':
    backend, *self_ips = sys.argv[4:]
    family = ipaddress.ip_address(addr).version
    dest = next(ip for ip in self_ips if ipaddress.ip_address(ip).version == family)
    trusted.check_hostname = False
    trusted.set_alpn_protocols(['http/1.1'])
    for name in (service, unknown, None):
        with dial(8444, name, trusted) as conn:
            assert conn.getpeercert()['subjectAltName'] == (('DNS', tcp_name),)
            assert conn.selected_alpn_protocol() is None
            conn.sendall(b'echo')
            with conn.makefile('rb') as stream:
                src, src_port, *_ = conn.getsockname()
                assert stream.readline() == f'PROXY TCP{family} {src} {dest} {src_port} {backend}\r\n'.encode()
                assert stream.read(4) == b'echo'
    print('trusted fixed service certificate, no ALPN, PROXY destination is the node IP and backend port, plaintext echo')
else:
    trusted.set_alpn_protocols(['http/1.1'])
    if mode == 'https':
        request(service, '/ok', (200, b'service'))
        request(service, '/missing', (404, b'404 page not found\n'))
        request(service, '/down', (502, b''))
        print('trusted service certificate, HTTP/1.1 service text, 404 and 502')
    elif mode == 'resumption':
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            trusted.minimum_version = trusted.maximum_version = version
            session = request(service, '/ok', (200, b'service'))
            request('node1.tail.test', '/ok', (200, b'service'), session=session)
        print('different SNI selects its own certificate in TLS 1.2 and TLS 1.3')
    else:
        request('node1.tail.test', '/ok', (200, b'service'))
        for name in (unknown, None):
            try:
                with dial(443, name, ssl._create_unverified_context()):
                    raise AssertionError(f'accepted SNI {name!r}')
            except ssl.SSLError as err:
                assert err.reason == 'TLSV1_ALERT_INTERNAL_ERROR', err
        print('authorized alternate SNI certificate, unknown and absent SNI rejected')
