"""Subscription import: format parsing and the management handlers.

The handlers are exercised against an in-memory config so nothing touches the
real file; the download itself is stubbed, because the point here is parsing
and bookkeeping, not reaching a provider.
"""
import os
import sys
import json
import logging

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))

logging.basicConfig(level=logging.INFO)

from fqsocks import config_file, subscription  # noqa: E402
from fqsocks.pages import upstream  # noqa: E402


CLASH = u"""proxies:
  - name: VM-1
    type: vmess
    server: vm.example.com
    port: 443
    uuid: 7917213a-c22a-4a00-9233-e31b671b4301
    alterId: 0
    cipher: aes-128-gcm
    tls: true
    servername: vm.example.com
    network: ws
    ws-opts:
      path: /vm
      headers:
        Host: vm.example.com
  - name: JP-1
    type: hysteria2
    server: jp.example.com
    port: 8443
    password: pw1
    sni: jp.example.com
    alpn: [h3]
  - name: JP-1 mirror
    type: hysteria2
    server: jp.example.com
    port: 8443
    password: pw1
    sni: jp.example.com
    alpn: [h3]
  - name: RE-1
    type: vless
    server: re.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: tcp
    tls: true
    servername: www.microsoft.com
    flow: xtls-rprx-vision
    reality-opts:
      public-key: PUBKEY
      short-id: 0a0b
    client-fingerprint: chrome
  - name: WS-1
    type: vless
    server: ws.example.com
    port: 2087
    uuid: 11111111-2222-3333-4444-555555555555
    network: ws
    tls: true
    servername: ws.example.com
    ws-opts:
      path: /ws-path
      headers:
        Host: ws.example.com
  - name: HTTP-1
    type: http
    server: http.example.com
    port: 995
    username: user
    password: pass
    tls: true
  - name: SS-1
    type: ss
    server: ss.example.com
    port: 8388
    cipher: aes-256-cfb
    password: sspass
  - name: Unsupported
    type: wireguard
    server: wg.example.com
    port: 51820
  - name: 剩余流量：98.6 GB
    type: vless
    server: 127.0.0.1
    port: 1
    uuid: notice-not-a-node
  - name: 套餐到期：2027-01-01
    type: vless
    server: 127.0.0.2
    port: 1
    uuid: another-notice
"""

LINKS = b"""vless://11111111-2222-3333-4444-555555555555@us.example.com:20856?type=tcp&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBKEY&sid=3e43ecfa&flow=xtls-rprx-vision#US-Reality
hysteria2://hy2pass@us.example.com:20854?sni=us.example.com&alpn=h3#US-Direct
ss://YWVzLTI1Ni1jZmI6cGFzc3dvcmQxMjM=@1.2.3.4:8388#SS-Base64
vmess://eyJ2IjoiMiIsInBzIjoiVk0tSlNPTiIsImFkZCI6InZtLmV4YW1wbGUuY29tIiwicG9ydCI6IjQ0MyIsImlkIjoiNzkxNzIxM2EtYzIyYS00YTAwLTkyMzMtZTMxYjY3MWI0MzAxIiwiYWlkIjoiMCIsInNjeSI6ImFlcy0xMjgtZ2NtIiwibmV0Ijoid3MiLCJ0eXBlIjoibm9uZSIsImhvc3QiOiJ2bS5leGFtcGxlLmNvbSIsInBhdGgiOiIvdm0iLCJ0bHMiOiJ0bHMiLCJzbmkiOiJ2bS5leGFtcGxlLmNvbSJ9
vmess://7917213a-c22a-4a00-9233-e31b671b4301@vm2.example.com:8443?type=ws&security=tls&path=%2Fvm2&host=vm2.example.com&sni=vm2.example.com#VM-URI
trojan://pw@9.9.9.9:443#Unsupported
"""

print('=== clash yaml ===')
servers, problems = subscription.parse_subscription(CLASH)
types = [proxy_type for proxy_type, _ in servers]
print('servers   :', types)
print('problems  :', problems)
# JP-1 and its mirror are the same endpoint, so only one survives.
assert types.count('Hysteria2') == 1, types
assert types.count('VLESS') == 2, types
assert types.count('HTTP') == 1, types
assert types.count('Shadowsocks') == 1, types
assert types.count('VMess') == 1, types
vmess_settings = [settings for proxy_type, settings in servers if proxy_type == 'VMess'][0]
assert vmess_settings['uuid'] == '7917213a-c22a-4a00-9233-e31b671b4301', vmess_settings
assert vmess_settings['cipher'] == 'aes-128-gcm', vmess_settings
assert vmess_settings['network'] == 'ws', vmess_settings
assert vmess_settings['security'] == 'tls', vmess_settings
assert vmess_settings['ws_path'] == '/vm', vmess_settings
assert vmess_settings['ws_host'] == 'vm.example.com', vmess_settings
assert any('wireguard' in problem for problem in problems)
# Airports mix account notices into the proxy list ("remaining traffic",
# "plan expires"). They point at fake endpoints, so they must not survive as
# a node the user can select and that can never connect.
assert not any('剩余流量' in (settings.get('name') or '')
               for _, settings in servers), [s.get('name') for _, s in servers]
assert not any('套餐到期' in (settings.get('name') or '')
               for _, settings in servers), [s.get('name') for _, s in servers]

by_name = dict((settings.get('name'), (proxy_type, settings)) for proxy_type, settings in servers)
reality_type, reality = by_name['RE-1']
assert reality_type == 'VLESS'
assert reality['security'] == 'reality'
assert reality['public_key'] == 'PUBKEY'
assert reality['short_id'] == '0a0b'
assert reality['flow'] == 'xtls-rprx-vision'
assert reality['fingerprint'] == 'chrome'
print('reality   :', {k: reality[k] for k in ('security', 'public_key', 'short_id', 'flow')})

ws_type, ws = by_name['WS-1']
assert ws['network'] == 'ws'
assert ws['ws_path'] == '/ws-path'
assert ws['ws_host'] == 'ws.example.com'
print('ws        :', {k: ws[k] for k in ('network', 'ws_path', 'ws_host')})

http_type, http_server = by_name['HTTP-1']
assert http_type == 'HTTP'
assert http_server['transport_type'] == 'SSL'
assert http_server['traffic_type'] == 'HTTP/HTTPS'
print('http      :', {k: http_server[k] for k in ('transport_type', 'traffic_type')})

hy2_type, hy2 = by_name['JP-1']
assert hy2['alpn'] == 'h3'
assert hy2['password'] == 'pw1'
print('hysteria2 :', {k: hy2[k] for k in ('alpn', 'password')})

print()
print('=== share links ===')
link_servers, link_problems = subscription.parse_subscription(LINKS)
link_types = [proxy_type for proxy_type, _ in link_servers]
print('servers   :', link_types)
print('problems  :', link_problems)
# dedupe reorders the list, so compare the multiset rather than the sequence
assert sorted(link_types) == sorted(['VLESS', 'VMess', 'VMess', 'Hysteria2', 'Shadowsocks']), link_types
assert any('unsupported scheme' in problem for problem in link_problems)

link_by_name = dict((settings.get('name'), (proxy_type, settings)) for proxy_type, settings in link_servers)
_, link_reality = link_by_name['US-Reality']
assert link_reality['public_key'] == 'PUBKEY'
assert link_reality['security'] == 'reality'
_, vmess_json = link_by_name['VM-JSON']
assert vmess_json['uuid'] == '7917213a-c22a-4a00-9233-e31b671b4301', vmess_json
assert vmess_json['cipher'] == 'aes-128-gcm', vmess_json
assert vmess_json['network'] == 'ws', vmess_json
assert vmess_json['security'] == 'tls', vmess_json
assert vmess_json['ws_path'] == '/vm', vmess_json
assert vmess_json['ws_host'] == 'vm.example.com', vmess_json
print('vmess json:', {k: vmess_json[k] for k in ('network', 'security', 'ws_path', 'cipher')})

_, vmess_uri = link_by_name['VM-URI']
assert vmess_uri['host'] == 'vm2.example.com', vmess_uri
assert vmess_uri['port'] == 8443, vmess_uri
assert vmess_uri['network'] == 'ws', vmess_uri
assert vmess_uri['ws_path'] == '/vm2', vmess_uri
assert vmess_uri['sni'] == 'vm2.example.com', vmess_uri
print('vmess uri :', {k: vmess_uri[k] for k in ('host', 'port', 'ws_path')})

_, link_ss = link_by_name['SS-Base64']
assert link_ss['encrypt_method'] == 'aes-256-cfb'
assert link_ss['password'] == 'password123'
print('ss base64 :', {k: link_ss[k] for k in ('encrypt_method', 'password')})

print()
print('=== base64 wrapped document ===')
import base64
wrapped = base64.b64encode(LINKS)
wrapped_servers, _ = subscription.parse_subscription(wrapped)
assert len(wrapped_servers) == 5, len(wrapped_servers)
print('servers   :', len(wrapped_servers))

print()
print('=== junk inputs are reported, not raised ===')
for label, blob in (('empty', b''),
                    ('html', b'<html><body>404</body></html>'),
                    ('json', b'{"proxies": []}'),
                    ('garbage', b'!!!!not base64!!!!')):
    junk_servers, junk_problems = subscription.parse_subscription(blob)
    print('  %-8s servers=%d problem=%r' % (label, len(junk_servers), junk_problems[0]))
    assert not junk_servers
    assert junk_problems

# --- handler level ---------------------------------------------------------
print()
print('=== handlers against an in-memory config ===')
store = {'config': config_file.DEFAULT_CONFIG()}


def fake_read_config():
    return json.loads(json.dumps(store['config']))


def fake_update_config(apply=None, **kwargs):
    config = json.loads(json.dumps(store['config']))
    config.update(kwargs)
    if apply:
        apply(config)
    store['config'] = config


upstream.config_file.read_config = fake_read_config
upstream.config_file.update_config = fake_update_config
upstream.disable_proxies = lambda: None
upstream.enable_proxies = lambda: None


class Field(object):
    def __init__(self, value):
        self.value = value


def build_environ(**kwargs):
    return {
        'select_text': lambda en, zh: zh,
        'REQUEST_ARGUMENTS': dict((k, Field(v)) for k, v in kwargs.items()),
    }


def call(handler, **kwargs):
    out = handler(build_environ(**kwargs), lambda status, headers: None)
    if isinstance(out, (bytes, str)):
        out = [out]
    return b''.join(chunk.encode('utf-8') if isinstance(chunk, str) else chunk
                    for chunk in (out or [])).decode('utf-8')


upstream.fetch_subscription = lambda url: CLASH
error = call(upstream.handle_add_subscription, url='https://provider/sub')
print('import error:', repr(error))
assert '' == error
servers_now = store['config']['private_servers']
subscriptions = store['config']['subscriptions']
print('servers     :', len(servers_now))
print('subscription:', len(subscriptions))
assert len(servers_now) == 6, len(servers_now)
assert len(subscriptions) == 1
subscription_id = list(subscriptions)[0]
assert len(subscriptions[subscription_id]['proxy_ids']) == len(servers_now)
assert all(server['subscription_id'] == subscription_id for server in servers_now.values())

listed = json.loads(call(upstream.handle_list_subscriptions))
print('listed      :', listed)
assert len(listed) == 1
assert listed[0]['count'] == len(servers_now)
assert listed[0]['url'] == 'https://provider/sub'

# a refresh swaps the whole set, leaving nothing of the old list behind
shrink = b"""proxies:
  - name: Only
    type: hysteria2
    server: only.example.com
    port: 8443
    password: pw
    sni: only.example.com
"""
upstream.fetch_subscription = lambda url: shrink
error = call(upstream.handle_refresh_subscription)
print('refresh err :', repr(error))
assert '' == error
servers_now = store['config']['private_servers']
assert len(servers_now) == 1, sorted(servers_now)
assert 'Only' == list(servers_now.values())[0]['name']

error = call(upstream.handle_delete_subscription, subscription_id=subscription_id)
print('delete err  :', repr(error))
assert not store['config']['private_servers']
assert not store['config']['subscriptions']

print()
print('=== validation messages ===')
print('  empty url  :', call(upstream.handle_add_subscription, url=''))
print('  bad scheme :', call(upstream.handle_add_subscription, url='ftp://x/y'))


def unreachable(url):
    raise IOError('connection refused')


upstream.fetch_subscription = unreachable
print('  fetch fail :', call(upstream.handle_add_subscription, url='https://x/y'))

upstream.fetch_subscription = lambda url: b'<html>404</html>'
print('  unparsable :', call(upstream.handle_add_subscription, url='https://x/y'))
assert not store['config']['private_servers']

print()
print('=== subscription authorisation: nothing lands on failure ===')
upstream.fetch_subscription = lambda url: CLASH
call(upstream.handle_add_subscription, url='https://provider/sub')
before = len(store['config']['private_servers'])
upstream.fetch_subscription = unreachable
call(upstream.handle_add_subscription, url='https://provider/other')
after = len(store['config']['private_servers'])
print('  servers before/after failed import: %d/%d' % (before, after))
assert before == after

print()
print('ALL TESTS PASSED')
