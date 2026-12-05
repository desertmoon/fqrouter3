"""SNI extraction from a TLS ClientHello.

The proxy forwards to ``client.host`` when it can recover the name, and to
``client.dst_ip`` otherwise. On a censored network the locally resolved IP is
often poisoned, so losing the name silently breaks every site whose host name
the extractor cannot handle.

YouTube serves video from hosts like ``rr1---sn-npoeenek.googlevideo.com``.
The original character class was ``[\\w\\.]``, which stops at the first hyphen
and therefore matched nothing at all -- the whole name was dropped, not
truncated. Every video segment then went to a Facebook-owned IP.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'stubs'))

from fqsocks.gateways.proxy_client import parse_sni_domain  # noqa: E402


def client_hello(host):
    """Build just enough of a ClientHello for the SNI extractor to bite."""
    name = host.encode('ascii')
    server_name = b'\x00' + len(name).to_bytes(2, 'big') + name
    server_name_list = len(server_name).to_bytes(2, 'big') + server_name
    extension = b'\x00\x00' + len(server_name_list).to_bytes(2, 'big') + server_name_list
    return (b'\x16\x03\x01' + b'\x00\x00'          # record header, length patched below
            + b'\x01\x00\x00\x00'                  # handshake header
            + b'\x00' * 32 + b'\x00'               # random, session id length
            + extension)


print('=== host names that must survive extraction ===')
CASES = [
    'www.youtube.com',
    'm.youtube.com',
    'i.ytimg.com',
    'yt3.ggpht.com',
    'redirector.googlevideo.com',
    # the ones the old regex dropped entirely
    'rr1---sn-npoeenek.googlevideo.com',
    'rr1---sn-ojnpo5-ci.googlevideo.com',
    'r1---sn-4g5e6nez.googlevideo.com',
    'www.google-analytics.com',
    'my-site.example.com',
]
failed = []
for host in CASES:
    got = parse_sni_domain(client_hello(host))
    mark = 'ok  ' if got == host else 'FAIL'
    if got != host:
        failed.append(host)
    print('  %s %-42s -> %r' % (mark, host, got))

print()
print('=== a hello without SNI yields an empty name, not garbage ===')
plain = (b'\x16\x03\x01' + b'\x00\x00' + b'\x01\x00\x00\x00'
         + b'\x00' * 32 + b'\x00')
empty = parse_sni_domain(plain)
print('  no-extension -> %r' % empty)
assert '' == empty, empty

print()
print('=== garbage does not raise ===')
for blob in (b'', b'\x00', b'\x00\x00', b'\x00\x00\x05abc', os.urandom(64)):
    parse_sni_domain(blob)
print('  survived %d junk inputs' % 5)

assert not failed, 'SNI lost for: %s' % failed
print()
print('ALL TESTS PASSED')
