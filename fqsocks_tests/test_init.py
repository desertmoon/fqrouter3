import sys
import os
import socket
import logging
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'stubs'))

logging.basicConfig(level=logging.INFO, format='%(levelname)s %(name)s %(message)s')

DST_IP = socket.gethostbyname('example.com')

from fqsocks.gateways import proxy_client
from fqsocks.proxies.vless import VlessProxy
from fqsocks.proxies.hysteria2 import Hysteria2Proxy

BASE = '/tmp/fqtest_init'
if not os.path.isdir(BASE):
    os.makedirs(BASE)

config = {
    'config_file': os.path.join(BASE, 'fqsocks.json'),
    'proxy_helper': {'path': os.environ.get('FQPROXY_HELPER', '/tmp/fqproxy-helper'), 'vpn': False},
    'private_servers': {
        'v1': {
            'proxy_type': 'VLESS',
            'host': '127.0.0.1',
            'port': 18443,
            'uuid': '7917213a-c22a-4a00-9233-e31b671b4301',
            'security': 'none',
            'network': 'tcp',
        },
        'h1': {
            'proxy_type': 'Hysteria2',
            'host': '127.0.0.1',
            'port': 18444,
            'password': 'testpass',
            'sni': 'example.com',
            'insecure': 'true',
        },
    },
}

proxy_client.init_private_proxies(config)

print('proxies: %s' % proxy_client.proxies)
assert len(proxy_client.proxies) == 2, proxy_client.proxies
by_id = dict((proxy.proxy_id, proxy) for proxy in proxy_client.proxies)
assert isinstance(by_id['v1'], VlessProxy), by_id['v1']
assert isinstance(by_id['h1'], Hysteria2Proxy), by_id['h1']
assert by_id['v1'].local_port, 'VLESS proxy has no local port'
assert by_id['h1'].local_port, 'Hysteria2 proxy has no local port'


class DummyCounter(object):
    def sending(self, bytes_count):
        pass

    def received(self, bytes_count):
        pass


class SocketWithCounter(object):
    def __init__(self, sock):
        self._sock = sock
        self.counter = DummyCounter()

    def __getattr__(self, name):
        return getattr(self._sock, name)

    def __setattr__(self, name, value):
        if name in ('_sock', 'counter'):
            object.__setattr__(self, name, value)
        else:
            setattr(self._sock, name, value)


class FakeClient(object):
    def __init__(self, dst_ip, dst_port, peeked_data=''):
        self.dst_ip = dst_ip
        self.dst_port = dst_port
        self.host = ''
        self.peeked_data = peeked_data
        self.forwarding_by = None
        self.forward_started = False
        self.resources = []

    def create_tcp_socket(self, server_ip, server_port, connect_timeout):
        sock = SocketWithCounter(
            socket.create_connection((server_ip, server_port), connect_timeout))
        self.resources.append(sock)
        return sock

    def forward(self, upstream_sock, timeout=7, after_started_timeout=360,
                encrypt=None, decrypt=None, delayed_penalty=None,
                on_forward_started=None):
        upstream_sock.settimeout(timeout)
        self.forward_started = True
        if on_forward_started:
            on_forward_started()
        received = []
        while True:
            try:
                chunk = upstream_sock.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            received.append(chunk)
            if b''.join(received).find(b'\r\n\r\n') >= 0:
                break
        upstream_sock.close()
        self.response = b''.join(received)

    def fall_back(self, reason, delayed_penalty=None):
        raise RuntimeError('fall back: %s' % reason)


for proxy_id in ['v1', 'h1']:
    proxy = by_id[proxy_id]
    client = FakeClient(DST_IP, 80, peeked_data='GET / HTTP/1.1\r\nHost: example.com\r\n\r\n'.encode('utf-8'))
    began_at = time.time()
    proxy.forward(client)
    first_line = client.response.split(b'\r\n')[0].decode('utf-8', 'replace')
    print('%s -> %s (%.2fs, %s bytes)' % (proxy_id, first_line, time.time() - began_at, len(client.response)))
    assert '200' in first_line, client.response

proxy_client.stop_proxy_helper()
assert proxy_client.proxy_helper is None
print('ALL TESTS PASSED')
