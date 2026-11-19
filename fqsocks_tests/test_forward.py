import os
import sys
import time
import socket
import logging

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'stubs'))

from fqsocks import networking
from fqsocks import stat
from fqsocks.proxies import helper
from fqsocks.proxies.vless import VlessProxy
from fqsocks.proxies.hysteria2 import Hysteria2Proxy

logging.basicConfig(level=logging.INFO, format='%(levelname)s %(name)s %(message)s')

DST_IP = socket.gethostbyname('example.com')


class SocketWithCounter(object):
    """gevent sockets accept arbitrary attributes; plain sockets do not."""

    def __init__(self, sock):
        self._sock = sock
        self.counter = None

    def __getattr__(self, name):
        return getattr(self._sock, name)

    def __setattr__(self, name, value):
        if name in ('_sock', 'counter'):
            object.__setattr__(self, name, value)
        else:
            setattr(self._sock, name, value)


class DummyCounter(object):
    def sending(self, bytes_count):
        pass

    def received(self, bytes_count):
        pass


class FakeClient(object):
    """The subset of ProxyClient that Proxy.do_forward and forward() use."""

    def __init__(self, dst_ip, dst_port, peeked_data=''):
        self.dst_ip = dst_ip
        self.dst_port = dst_port
        self.host = ''
        self.peeked_data = peeked_data
        self.forwarding_by = None
        self.forward_started = False
        self.resources = []
        self.fell_back = None
        self.received = b''

    def create_tcp_socket(self, server_ip, server_port, connect_timeout):
        sock = SocketWithCounter(
            networking.create_tcp_socket(server_ip, server_port, connect_timeout))
        # stat.opened() monkey-patches sock.close, which only works on gevent's
        # socket object; this harness runs on plain sockets, so use a stub.
        sock.counter = DummyCounter()
        self.resources.append(sock)
        return sock

    def fall_back(self, reason=None, delayed_penalty=None):
        self.fell_back = reason
        raise RuntimeError('fall back: %s' % reason)

    def forward(self, upstream_sock, timeout=7, after_started_timeout=360, encrypt=None,
                decrypt=None, delayed_penalty=None, on_forward_started=None):
        # do_forward() already pushed peeked_data; ProxyClient.forward() only
        # pumps bytes in both directions.
        upstream_sock.settimeout(timeout)
        self.forward_started = True
        if on_forward_started:
            on_forward_started()
        while True:
            chunk = upstream_sock.recv(4096)
            if not chunk:
                break
            self.received += chunk
        upstream_sock.close()


config = {
    'config_file': '/tmp/fqtest2/fqsocks.json',
    'proxy_helper': {'path': os.environ.get('FQPROXY_HELPER', '/tmp/fqproxy-helper'),
                     'vpn': False, 'log_level': 'warning'},
}
if not os.path.isdir('/tmp/fqtest2'):
    os.makedirs('/tmp/fqtest2')
proxy_helper = helper.ProxyHelper(config)

entries = [
    VlessProxy.to_entry('v1', {
        'host': '127.0.0.1', 'port': '18443',
        'uuid': '7917213a-c22a-4a00-9233-e31b671b4301',
    }),
    Hysteria2Proxy.to_entry('h1', {
        'host': '127.0.0.1', 'port': '18444',
        'password': 'testpass', 'sni': 'example.com', 'insecure': 'true',
    }),
]
ports = proxy_helper.ensure_started(entries)

for entry in entries:
    cls = VlessProxy if entry['type'] == 'vless' else Hysteria2Proxy
    proxy = cls(entry['host'], entry['port'], proxy_helper, local_port=ports[entry['id']])

    request = b'GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n'
    client = FakeClient(DST_IP, 80, peeked_data=request)
    begin_at = time.time()
    proxy.forward(client)
    status = client.received.split(b'\r\n')[0].decode('utf-8', 'replace')
    print('%s -> %s (%.2fs, %s bytes)' % (entry['id'], status, time.time() - begin_at, len(client.received)))
    assert '200' in status, status
    assert client.fell_back is None, client.fell_back
    assert client.forward_started
    assert proxy.latency > 0, proxy.latency
    assert proxy.failed_times == 0

# a proxy that never got a local port must fall back instead of hanging
broken = VlessProxy('127.0.0.1', 18443, proxy_helper, local_port=None)
client = FakeClient(DST_IP, 80, peeked_data='GET / HTTP/1.1\r\n\r\n'.encode('utf-8'))
try:
    broken.forward(client)
    raise AssertionError('should have fallen back')
except RuntimeError:
    pass
print('BROKEN PROXY -> %s' % client.fell_back)
assert client.fell_back

proxy_helper.stop()
print('ALL TESTS PASSED')
