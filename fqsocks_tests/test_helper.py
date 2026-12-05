import os
import sys
import json
import time
import socket
import logging

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'stubs'))

from fqsocks.proxies import helper
from fqsocks.proxies.vless import VlessProxy
from fqsocks.proxies.vmess import VmessProxy
from fqsocks.proxies.hysteria2 import Hysteria2Proxy

logging.basicConfig(level=logging.INFO, format='%(levelname)s %(name)s %(message)s')

helper.find_helper = lambda config=None: os.environ.get('FQPROXY_HELPER', '/tmp/fqproxy-helper')

config = {
    'config_file': '/tmp/fqtest/fqsocks.json',
    'proxy_helper': {'path': os.environ.get('FQPROXY_HELPER', '/tmp/fqproxy-helper'),
                     'vpn': False, 'log_level': 'warning'},
}
if not os.path.isdir('/tmp/fqtest'):
    os.makedirs('/tmp/fqtest')

proxy_helper = helper.ProxyHelper(config)

entries = [
    VlessProxy.to_entry('v1', {
        'host': '127.0.0.1', 'port': '18443',
        'uuid': '7917213a-c22a-4a00-9233-e31b671b4301',
        'network': 'tcp', 'security': 'none',
    }),
    Hysteria2Proxy.to_entry('h1', {
        'host': '127.0.0.1', 'port': '18444',
        'password': 'testpass', 'sni': 'example.com', 'insecure': 'true',
    }),
    VmessProxy.to_entry('m1', {
        'host': '127.0.0.1', 'port': '18445',
        'uuid': '7917213a-c22a-4a00-9233-e31b671b4301',
        'cipher': 'auto', 'network': 'tcp', 'security': 'none',
    }),
]
ports = proxy_helper.ensure_started(entries)
print('PORTS', ports)
assert ports.get('v1') and ports.get('h1') and ports.get('m1'), ports

for entry in entries:
    classes = {'vless': VlessProxy, 'vmess': VmessProxy, 'hysteria2': Hysteria2Proxy}
    proxy = classes[entry['type']](
        entry['host'], entry['port'], proxy_helper, local_port=ports[entry['id']])
    begin_at = time.time()
    sock = socket.create_connection(('127.0.0.1', proxy.local_port), 5)
    # the connect timeout must not leak into the read: the first Hysteria2
    # request also pays for the QUIC handshake
    sock.settimeout(30)
    helper.socks5_connect(sock, 'example.com', 80)
    sock.sendall(b'GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n')
    data = b''
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    sock.close()
    status = data.split(b'\r\n')[0].decode('utf-8', 'replace')
    print('%s -> %s (%.2fs)' % (entry['id'], status, time.time() - begin_at))
    assert '200' in status, status

# restarting with the same entries must reuse the running process
process = proxy_helper.process
assert proxy_helper.ensure_started(entries) == ports
assert proxy_helper.process is process, 'should not have restarted'

# a changed configuration must restart it
changed = [entries[0]]
ports2 = proxy_helper.ensure_started(changed)
print('PORTS AFTER CHANGE', ports2)
assert ports2.get('v1') and not ports2.get('h1')

proxy_helper.stop()
print('HELPER STOPPED')
print('ALL TESTS PASSED')
