import os
import sys
import logging

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'stubs'))

logging.basicConfig(level=logging.INFO)


class FakeArgument(object):
    def __init__(self, value):
        self.value = value


class FakeEnviron(object):
    def __init__(self, **kwargs):
        self['select_text'] = lambda en, zh: en

    def __setitem__(self, key, value):
        self.__dict__[key] = value


def build_environ(**kwargs):
    environ = {
        'select_text': lambda en, zh: en,
        'REQUEST_ARGUMENTS': dict((key, FakeArgument(value)) for key, value in kwargs.items()),
    }
    return environ


from fqsocks.pages import upstream

# VLESS over REALITY
environ = build_environ(
    proxy_type='VLESS', host='v.example.com', port='443',
    uuid='7917213a-c22a-4a00-9233-e31b671b4301', security='reality',
    network='tcp', sni='www.microsoft.com', public_key='PUBKEY', short_id='ab',
    flow='xtls-rprx-vision', fingerprint='chrome', insecure='')
result = upstream.to_private_server(environ)
print('VLESS/REALITY ->', result)
assert not isinstance(result, str), result
assert result['security'] == 'reality'
assert result['port'] == 443
assert result['public_key'] == 'PUBKEY'
assert result['insecure'] == ''

# missing uuid must be rejected
result = upstream.to_private_server(build_environ(
    proxy_type='VLESS', host='v.example.com', port='443', uuid=''))
print('VLESS without uuid ->', result)
assert isinstance(result, str)

# REALITY without public key must be rejected
result = upstream.to_private_server(build_environ(
    proxy_type='VLESS', host='v.example.com', port='443',
    uuid='u', security='reality', sni='s', public_key=''))
print('REALITY without key ->', result)
assert isinstance(result, str)

# Hysteria2
result = upstream.to_private_server(build_environ(
    proxy_type='Hysteria2', host='h.example.com', port='8443',
    password='secret', sni='h.example.com', insecure='true',
    obfs='salamander', obfs_password='obfs', up='50 mbps', down='100 mbps',
    congestion='brutal'))
print('Hysteria2 ->', result)
assert result['port'] == 8443
assert result['obfs'] == 'salamander'
assert result['insecure'] == 'true'

# salamander without password must be rejected
result = upstream.to_private_server(build_environ(
    proxy_type='Hysteria2', host='h.example.com', port='8443', obfs='salamander'))
print('salamander without password ->', result)
assert isinstance(result, str)

# bad port
result = upstream.to_private_server(build_environ(
    proxy_type='Hysteria2', host='h.example.com', port='abc'))
print('bad port ->', result)
assert isinstance(result, str)

# VMess over WebSocket + TLS
result = upstream.to_private_server(build_environ(
    proxy_type='VMess', host='m.example.com', port='443',
    uuid='7917213a-c22a-4a00-9233-e31b671b4301', cipher='aes-128-gcm',
    network='ws', security='tls', sni='m.example.com',
    ws_path='/vm', ws_host='m.example.com', alpn='h2,http/1.1'))
print('VMess ->', result)
assert not isinstance(result, str), result
assert result['port'] == 443
assert result['uuid'] == '7917213a-c22a-4a00-9233-e31b671b4301'
assert result['cipher'] == 'aes-128-gcm'
assert result['network'] == 'ws'
assert result['security'] == 'tls'
assert result['ws_path'] == '/vm'

# an absent cipher must fall back to auto, never to an empty string, because
# xray rejects a VMess user without a security setting
result = upstream.to_private_server(build_environ(
    proxy_type='VMess', host='m.example.com', port='443',
    uuid='7917213a-c22a-4a00-9233-e31b671b4301'))
print('VMess default cipher ->', result['cipher'])
assert result['cipher'] == 'auto', result['cipher']
assert result['network'] == 'tcp', result['network']
assert result['security'] == 'none', result['security']

# missing uuid must be rejected
result = upstream.to_private_server(build_environ(
    proxy_type='VMess', host='m.example.com', port='443', uuid=''))
print('VMess without uuid ->', result)
assert isinstance(result, str)

# missing host must be rejected
result = upstream.to_private_server(build_environ(
    proxy_type='VMess', host='', port='443', uuid='u'))
print('VMess without host ->', result)
assert isinstance(result, str)

# bad port
result = upstream.to_private_server(build_environ(
    proxy_type='VMess', host='m.example.com', port='abc', uuid='u'))
print('VMess bad port ->', result)
assert isinstance(result, str)

print('ALL TESTS PASSED')
