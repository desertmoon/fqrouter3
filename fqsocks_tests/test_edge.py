"""Degradation cases for the VLESS/Hysteria2 sidecar.

A config with only legacy proxies must not spawn the sidecar at all, and a
missing binary must leave the proxy list empty instead of raising.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'stubs'))

HELPER = os.environ.get('FQPROXY_HELPER', '/tmp/fqproxy-helper')

from fqsocks.gateways import proxy_client

LEGACY_SERVER = {'proxy_type': 'Shadowsocks', 'host': '127.0.0.1', 'port': '19999',
                 'password': 'x', 'encrypt_method': 'table'}


def new_config(helper_path, private_servers):
    return {
        'proxy_helper': {'path': helper_path, 'vpn': False, 'log_level': 'warning'},
        'config_file': '/tmp/fqsocks-edge.json',
        'private_servers': private_servers,
    }


def init(config):
    proxy_client.proxies = []
    proxy_client.proxy_helper = None
    proxy_client.init_private_proxies(config)
    return list(proxy_client.proxies)


# 1. legacy-only config must not start the sidecar
proxies = init(new_config(HELPER, {'s1': LEGACY_SERVER}))
assert proxy_client.proxy_helper is None, 'the sidecar must not start for legacy proxies'
assert len(proxies) == 1, len(proxies)
print('legacy-only -> no sidecar, %d proxy' % len(proxies))

# 2. a missing binary must degrade instead of raising
proxies = init(new_config('/nonexistent/fqproxy-helper', {
    'v1': {'proxy_type': 'VLESS', 'host': '127.0.0.1', 'port': '18443',
           'uuid': '7917213a-c22a-4a00-9233-e31b671b4301'},
}))
assert len(proxies) == 0, 'no proxy can exist without the sidecar'
print('missing binary -> %d proxies' % len(proxies))

# 3. a proxy that fails validation must not hide the valid ones
proxies = init(new_config(HELPER, {
    'bad': {'proxy_type': 'VLESS', 'host': '127.0.0.1'},  # no port at all
    'v1': {'proxy_type': 'VLESS', 'host': '127.0.0.1', 'port': '18443',
           'uuid': '7917213a-c22a-4a00-9233-e31b671b4301', 'security': 'none',
           'network': 'tcp'},
}))
assert len(proxies) == 1, 'the invalid proxy must not take the valid one down'
print('one invalid of two -> %d proxy' % len(proxies))

proxy_client.stop_proxy_helper()
assert proxy_client.proxy_helper is None

print('ALL TESTS PASSED')
