"""A config that mixes VLESS, VMess, Hysteria2 and a legacy proxy.

The sidecar must host only the sidecar protocols while the Shadowsocks proxy
keeps working the old way. Needs the three xray test servers to be running:

    xray run -c vless-server.json   # 127.0.0.1:18443
    xray run -c hy2-server.json     # 127.0.0.1:18444
    xray run -c vmess-server.json   # 127.0.0.1:18445
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'stubs'))

HELPER = os.environ.get('FQPROXY_HELPER', '/tmp/fqproxy-helper')

from fqsocks.gateways import proxy_client

config = {
    'proxy_helper': {'path': HELPER, 'vpn': False, 'log_level': 'warning'},
    'config_file': '/tmp/fqsocks-mixed.json',
    'private_servers': {
        'v1': {'proxy_type': 'VLESS', 'host': '127.0.0.1', 'port': '18443',
               'uuid': '7917213a-c22a-4a00-9233-e31b671b4301', 'security': 'none',
               'network': 'tcp'},
        'h1': {'proxy_type': 'Hysteria2', 'host': '127.0.0.1', 'port': '18444',
               'password': 'testpass', 'insecure': 'true', 'sni': 'example.com'},
        'm1': {'proxy_type': 'VMess', 'host': '127.0.0.1', 'port': '18445',
               'uuid': '7917213a-c22a-4a00-9233-e31b671b4301', 'cipher': 'auto',
               'security': 'none', 'network': 'tcp'},
        's1': {'proxy_type': 'Shadowsocks', 'host': '127.0.0.1', 'port': '19999',
               'password': 'x', 'encrypt_method': 'table'},
    }
}

proxy_client.proxies = []
proxy_client.proxy_helper = None
proxy_client.init_private_proxies(config)

names = sorted(type(p).__name__ for p in proxy_client.proxies)
print('PROXIES %s' % names)
assert 'VlessProxy' in names, names
assert 'Hysteria2Proxy' in names, names
assert 'VmessProxy' in names, names
assert 'ShadowSocksProxy' in names, names
assert len(proxy_client.proxies) == 4, len(proxy_client.proxies)

for proxy in proxy_client.proxies:
    print('%s -> local_port=%s' % (type(proxy).__name__, getattr(proxy, 'local_port', 'n/a')))

proxy_client.stop_proxy_helper()
assert proxy_client.proxy_helper is None

print('ALL TESTS PASSED')
