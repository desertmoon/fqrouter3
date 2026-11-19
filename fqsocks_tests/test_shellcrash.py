#!/usr/bin/env python3
"""Test ShellCrash provider nodes through fqrouter3's proxy implementations.

Usage:
    FQPROXY_HELPER=/tmp/fqproxy-helper python3 test_shellcrash.py

Reads /tmp/sc-test/{mc,ktm,vps}.yaml, picks representative nodes per protocol,
and exercises them via fqsocks proxy objects (HttpConnectProxy, VlessProxy,
Hysteria2Proxy).  Reports latency and HTTP status for each.

The harness wraps plain sockets in an attribute-tolerant shim because fqsocks'
normal gevent sockets accept `.counter`; it also uses a system-DNS fallback for
standalone Proxy.proxy_ip resolution.
"""
import os
import sys
import socket
import time
import json
import hashlib
import traceback

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))

import yaml

from fqsocks.proxies.http_connect import HttpConnectProxy
from fqsocks.proxies.vless import VlessProxy
from fqsocks.proxies.hysteria2 import Hysteria2Proxy
from fqsocks.proxies.helper import ProxyHelper
from fqsocks import networking

DST_HOST = 'www.gstatic.com'
DST_IP = None  # resolved lazily (SOCKS5 sends domain, HTTP CONNECT uses IP)
HTTP_REQ = b'GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n'


class SocketWithCounter(object):
    """gevent sockets accept arbitrary attributes; plain sockets do not."""

    def __init__(self, sock):
        object.__setattr__(self, '_sock', sock)
        object.__setattr__(self, 'counter', None)

    def __getattr__(self, name):
        return getattr(object.__getattribute__(self, '_sock'), name)

    def __setattr__(self, name, value):
        if name in ('_sock', 'counter'):
            object.__setattr__(self, name, value)
        else:
            setattr(object.__getattribute__(self, '_sock'), name, value)


class DummyCounter(object):
    def sending(self, bytes_count):
        pass

    def received(self, bytes_count):
        pass


def http_get_via_proxy(proxy, timeout=15):
    """Drive proxy.do_forward() with a minimal ProxyClient stub."""

    class FakeClient:
        def __init__(self):
            self.dst_ip = DST_IP
            self.dst_port = 80
            self.peeked_data = HTTP_REQ
            self.forwarding_by = None
            self.forward_started = False
            self.resources = []
            self.fell_back = None
            self.received = b''

        def create_tcp_socket(self, ip, port, connect_timeout):
            s = SocketWithCounter(socket.create_connection((ip, port), timeout=connect_timeout))
            s.counter = DummyCounter()
            self.resources.append(s)
            return s

        def add_resource(self, r):
            self.resources.append(r)

        def fall_back(self, reason=None, delayed_penalty=None):
            self.fell_back = reason
            raise RuntimeError('fall_back: %s' % reason)

        def forward(self, upstream, timeout=7, **kw):
            upstream.settimeout(timeout)
            self.forward_started = True
            if kw.get('on_forward_started'):
                kw['on_forward_started']()
            chunks = []
            while True:
                try:
                    chunk = upstream.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                chunks.append(chunk)
                if b'\r\n\r\n' in b''.join(chunks):
                    break
            self.received = b''.join(chunks)
            upstream.close()

    client = FakeClient()
    begin = time.time()
    try:
        proxy.do_forward(client)
    except RuntimeError:
        pass
    except Exception as e:
        return False, 'exception: %s' % e, time.time() - begin
    elapsed = time.time() - begin
    if client.fell_back:
        return False, 'fallback: %s' % client.fell_back, elapsed
    if not client.received:
        return False, 'no response', elapsed
    first = client.received.split(b'\r\n')[0].decode('utf-8', 'replace')
    return ('204' in first or '200' in first), first, elapsed


def load_proxies(path):
    with open(path) as f:
        data = yaml.safe_load(f) or {}
    return data.get('proxies', []) or []


def pick(proxies, n=2):
    """Pick up to n nodes of each supported type, preferring reachable hosts."""
    supported = ('http', 'vless', 'hysteria2', 'hysteria')
    by_type = {}
    for node in proxies:
        t = str(node.get('type'))
        if t not in supported:
            continue
        by_type.setdefault(t, []).append(node)
    picked = {}
    for t, nodes in by_type.items():
        # IPv6 literals (e.g. 2400:...::49) are unreachable from this network
        filtered = [n for n in nodes if ':' not in str(n.get('server', ''))]
        picked[t] = (filtered or nodes)[:n]
    return picked


def as_list(value):
    if not value:
        return []
    if isinstance(value, (list, tuple)):
        return [str(x) for x in value]
    return [str(value)]


def node_id(node, seq):
    # helper ids must be unique and stable; node names may be unicode/duplicate
    return '%s-%s' % (seq, hashlib.md5(
        ('%s|%s|%s' % (node.get('name'), node.get('server'), node.get('port'))).encode('utf-8')
    ).hexdigest()[:8])


def test_http(node):
    def build():
        return HttpConnectProxy(
            node['server'], node['port'],
            username=node.get('username'), password=node.get('password'),
            is_secured=node.get('tls', False),
        )
    # the first TLS CONNECT to a cold node can time out; retry once before
    # declaring the node unusable
    ok, detail, elapsed = http_get_via_proxy(build())
    if not ok and ('timed out' in detail or 'no response' in detail):
        ok, detail, elapsed = http_get_via_proxy(build())
    return ok, detail, elapsed


def test_vless(node, helper, seq):
    entry = VlessProxy.to_entry(node_id(node, seq), {
        'host': node['server'],
        'port': node['port'],
        'uuid': node.get('uuid') or '',
        'flow': node.get('flow') or '',
        'network': node.get('network') or 'tcp',
        'security': 'reality' if node.get('reality-opts') else ('tls' if node.get('tls') else 'none'),
        'sni': node.get('servername') or node.get('sni') or '',
        'alpn': ','.join(as_list(node.get('alpn'))),
        'fingerprint': node.get('client-fingerprint') or '',
        'public_key': (node.get('reality-opts') or {}).get('public-key') or '',
        'short_id': (node.get('reality-opts') or {}).get('short-id') or '',
        'ws_path': (node.get('ws-opts') or {}).get('path') or '',
        'ws_host': ((node.get('ws-opts') or {}).get('headers') or {}).get('Host') or '',
        'insecure': node.get('skip-cert-verify', False),
    })
    ports = helper.ensure_started([entry])
    if entry['id'] not in ports:
        return False, 'helper did not start proxy (see helper log)', 0
    proxy = VlessProxy(node['server'], node['port'], helper, local_port=ports[entry['id']])
    return http_get_via_proxy(proxy)


def test_hysteria2(node, helper, seq):
    entry = Hysteria2Proxy.to_entry(node_id(node, seq), {
        'host': node['server'],
        'port': node['port'],
        'password': node.get('password') or node.get('auth') or node.get('auth-str') or '',
        'sni': node.get('sni') or node.get('servername') or '',
        'alpn': ','.join(as_list(node.get('alpn'))),
        'fingerprint': node.get('client-fingerprint') or '',
        'pin_sha256': node.get('pin-sha256') or '',
        'insecure': node.get('skip-cert-verify', False),
        'up': node.get('up') or '',
        'down': node.get('down') or '',
        'obfs': node.get('obfs') or '',
        'obfs_password': node.get('obfs-password') or '',
        'congestion': node.get('congestion-controller') or '',
    })
    ports = helper.ensure_started([entry])
    if entry['id'] not in ports:
        return False, 'helper did not start proxy (see helper log)', 0
    proxy = Hysteria2Proxy(node['server'], node['port'], helper, local_port=ports[entry['id']])
    return http_get_via_proxy(proxy)


def main():
    global DST_IP
    DST_IP = socket.gethostbyname(DST_HOST)
    print('target: %s (%s)' % (DST_HOST, DST_IP))
    print('system DNS resolve_ips(ca1.link.ac.cn): %s' % networking.resolve_ips('ca1.link.ac.cn'))

    base = '/tmp/sc-test'
    config = {
        'config_file': '/tmp/sc-test/fqsocks.json',
        'proxy_helper': {'path': os.environ.get('FQPROXY_HELPER', '/tmp/fqproxy-helper'),
                         'vpn': False, 'log_level': 'debug'},
    }
    helper = ProxyHelper(config)

    providers = {
        'mc': os.path.join(base, 'mc.yaml'),
        'ktm': os.path.join(base, 'ktm.yaml'),
        'vps': os.path.join(base, 'vps.yaml'),
    }

    results = {}
    seq = 0
    for name, path in providers.items():
        print('\n========== %s ==========' % name)
        proxies = load_proxies(path)
        picked = pick(proxies, n=2)
        print('  supported nodes per type: %s' % {k: len(v) for k, v in picked.items()})
        results[name] = []
        for ptype, nodes in picked.items():
            for node in nodes:
                seq += 1
                label = '%s | %s (%s:%s)' % (
                    ptype, node.get('name', '?'), node.get('server'), node.get('port'))
                try:
                    if ptype == 'http':
                        ok, detail, elapsed = test_http(node)
                    elif ptype == 'vless':
                        ok, detail, elapsed = test_vless(node, helper, seq)
                    elif ptype in ('hysteria2', 'hysteria'):
                        ok, detail, elapsed = test_hysteria2(node, helper, seq)
                    else:
                        continue
                    status = 'OK' if ok else 'FAIL'
                    print('  [%s] %-70s %.2fs  %s' % (status, label, elapsed, detail))
                    results[name].append({'type': ptype, 'name': node.get('name'),
                                          'server': node.get('server'), 'port': node.get('port'),
                                          'ok': ok, 'detail': detail, 'elapsed': elapsed})
                except Exception as e:
                    traceback.print_exc()
                    print('  [ERR] %-70s %s' % (label, e))
                    results[name].append({'type': ptype, 'name': node.get('name'),
                                          'server': node.get('server'), 'port': node.get('port'),
                                          'ok': False, 'detail': str(e), 'elapsed': 0})

    helper.stop()

    print('\n========== SUMMARY ==========')
    for name, items in results.items():
        ok = sum(1 for i in items if i['ok'])
        print('%s: %d/%d passed' % (name, ok, len(items)))

    with open('/tmp/sc-test/results.json', 'w') as f:
        json.dump(results, f, ensure_ascii=False, indent=2)


if __name__ == '__main__':
    main()
