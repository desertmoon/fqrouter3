# -*- coding: utf-8 -*-
"""The default-proxy pin decides which server answers first.

The picker used to be pure latency + random.choice, so every connection could
land on a different node. Pinning is what makes "use this one" stick, and the
three things that must hold are: the pin wins over latency, the pin is skipped
once it is dead or already tried, and clearing it restores the old behaviour.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))

from fqsocks.gateways import proxy_client
from fqsocks.proxies.direct import Proxy


class FakeClient(object):
    def __init__(self):
        self.tried_proxies = {}
        self.protocol = 'HTTPS'

    def has_tried(self, proxy):
        return proxy in self.tried_proxies


class FakeProxy(Proxy):
    """The base Proxy supports nothing; the picker filters on that first."""

    def is_protocol_supported(self, protocol, client=None):
        return True

    def __repr__(self):
        return 'FakeProxy[%s]' % self.proxy_id


def make_proxy(proxy_id, latency=None):
    proxy = FakeProxy()
    proxy.proxy_id = proxy_id
    if latency is not None:
        proxy.record_latency(latency)
    return proxy


def pick(proxies, default_proxy_id, client=None):
    proxy_client.proxies = proxies
    proxy_client.default_proxy_id = default_proxy_id
    return proxy_client._pick_proxy_supports(client or FakeClient())


def test_pin_wins_over_latency():
    fast = make_proxy('fast', latency=0.2)
    slow = make_proxy('slow', latency=9.0)
    for _ in range(20):
        assert pick([fast, slow], 'slow') is slow
    print('pin wins over latency: ok')


def test_pin_skipped_when_died():
    pinned = make_proxy('pinned', latency=5.0)
    pinned.died = True
    other = make_proxy('other', latency=1.0)
    assert pick([pinned, other], 'pinned') is other
    print('dead pin falls back to the latency pool: ok')


def test_pin_skipped_when_already_tried():
    pinned = make_proxy('pinned', latency=5.0)
    other = make_proxy('other', latency=1.0)
    client = FakeClient()
    client.tried_proxies[pinned] = 'failed'
    assert pick([pinned, other], 'pinned', client) is other
    print('already-tried pin falls back: ok')


def test_pin_ignored_when_absent():
    a = make_proxy('a', latency=1.0)
    b = make_proxy('b', latency=2.0)
    picked = set()
    for _ in range(50):
        picked.add(pick([a, b], 'does-not-exist'))
    assert picked <= {a, b} and a in picked
    print('unknown pin id is ignored: ok')


def test_no_pin_keeps_latency_pool():
    fast = [make_proxy('f%d' % i, latency=1.0 + i * 0.1) for i in range(5)]
    slow = make_proxy('slow', latency=8.0)
    picked = set()
    for _ in range(80):
        picked.add(pick(fast + [slow], None))
    assert slow not in picked, 'slow node must never win while faster ones live'
    assert picked <= set(fast[:3]), 'only the three fastest are candidates'
    print('no pin -> fastest three only: ok')


def test_ordering_puts_default_first():
    from fqsocks.pages import upstream
    stats = {
        'A': {'proxy_id': 'id-a'},
        'B': {'proxy_id': 'id-b'},
        'C': {'proxy_id': 'id-c'},
    }
    ordered = upstream.order_proxies_stats(stats, 'id-c')
    assert list(ordered.keys()) == ['C', 'A', 'B'], ordered.keys()
    ordered = upstream.order_proxies_stats(stats, None)
    assert list(ordered.keys()) == ['A', 'B', 'C']
    ordered = upstream.order_proxies_stats(stats, 'missing')
    assert list(ordered.keys()) == ['A', 'B', 'C']
    print('default proxy is listed first: ok')


def test_default_config_has_pin():
    from fqsocks import config_file
    assert 'default_proxy_id' in config_file.DEFAULT_CONFIG()
    assert config_file.DEFAULT_CONFIG()['default_proxy_id'] is None
    print('config carries default_proxy_id: ok')


def test_pinning_invalidates_exit_ip():
    """The bottom panel must not keep showing the previous server's address."""
    from fqsocks.pages import home
    import gevent

    spawned = []
    real_spawn = gevent.spawn
    gevent.spawn = lambda fn, *a, **kw: spawned.append(fn) or None
    try:
        home._ip_sb_cache['data'] = {'ip': '1.2.3.4', 'country': 'X', 'isp': 'Y'}
        home._ip_sb_cache['at'] = 12345.0
        home._ip_sb_cache['refreshing'] = False
        home.invalidate_ip_sb()
        assert home._ip_sb_cache['data'] is None, 'cached exit ip must be dropped'
        assert home._ip_sb_cache['at'] == 0
        assert home._ip_sb_cache['refreshing'] is True, 'a refresh must be scheduled'
        assert spawned, 'a lookup greenlet must be started'
        # A second call while one lookup is in flight must not stack up more.
        home.invalidate_ip_sb()
        assert len(spawned) == 1, spawned
    finally:
        gevent.spawn = real_spawn
        home._ip_sb_cache['refreshing'] = False
        home._ip_sb_cache['data'] = None
    print('pinning drops the cached exit ip: ok')


def test_exit_ip_lookup_prefers_pin():
    """The exit-IP panel must query through the pinned server, not by latency."""
    from fqsocks.gateways import proxy_client

    class Ranked(object):
        def __init__(self, proxy_id, latency):
            self.proxy_id = proxy_id
            self.local_port = 1
            self.latency = latency
            self.died = False
            self.calls = 0

        def record_latency(self, value):
            pass

    fast = Ranked('fast', 0.01)
    pinned = Ranked('pinned', 5.0)

    def fake_get_once(proxy, scheme, host, port, path, timeout):
        proxy.calls += 1
        return b'{"ip": "9.9.9.9"}'

    real_proxies = proxy_client.proxies
    real_get_once = proxy_client.http_get_once
    real_pin = proxy_client.default_proxy_id
    try:
        proxy_client.proxies = [fast, pinned]
        proxy_client.http_get_once = fake_get_once
        proxy_client.default_proxy_id = 'pinned'
        body = proxy_client.http_get_via_proxy('https://api.ip.sb/geoip', timeout=1)
        assert body == b'{"ip": "9.9.9.9"}'
        assert pinned.calls == 1, pinned.calls
        assert fast.calls == 0, 'the faster node must not answer the panel'
        print('exit ip lookup follows the pin: ok')
    finally:
        proxy_client.proxies = real_proxies
        proxy_client.http_get_once = real_get_once
        proxy_client.default_proxy_id = real_pin


def test_duplicate_name_row_keeps_the_pinned_id():
    """Two subscriptions can carry the same node name; the row must stay pinned."""
    from fqsocks.pages import upstream
    from fqsocks import stat, config_file

    class FakeProxy(object):
        def __init__(self, proxy_id, name):
            self.proxy_id = proxy_id
            self.public_name = 'HY2\t' + name
            self.died = False

    real_proxies = upstream.proxy_client.proxies
    real_counters = stat.counters
    real_read_config = config_file.read_config
    real_order = upstream.order_proxies_stats
    captured = {}

    def fake_order(stats, pin):
        captured['stats'] = stats
        return stats

    try:
        upstream.proxy_client.proxies = [
            FakeProxy('first', 'USA-1'),
            FakeProxy('second', 'USA-1'),
        ]
        stat.counters = []
        config_file.read_config = lambda: {'default_proxy_id': 'second'}
        upstream.order_proxies_stats = fake_order
        upstream.handle_list_proxies({'select_text': lambda a, b: a}, lambda *a: None)
        row = captured['stats']['HY2\tUSA-1']
        assert row['proxy_id'] == 'second', row['proxy_id']
        print('duplicate-name row keeps the pinned id: ok')
    finally:
        upstream.proxy_client.proxies = real_proxies
        stat.counters = real_counters
        config_file.read_config = real_read_config
        upstream.order_proxies_stats = real_order


def main():
    test_pin_wins_over_latency()
    test_pin_skipped_when_died()
    test_pin_skipped_when_already_tried()
    test_pin_ignored_when_absent()
    test_no_pin_keeps_latency_pool()
    test_ordering_puts_default_first()
    test_default_config_has_pin()
    test_pinning_invalidates_exit_ip()
    test_exit_ip_lookup_prefers_pin()
    test_duplicate_name_row_keeps_the_pinned_id()
    print('ALL TESTS PASSED')


if __name__ == '__main__':
    main()
