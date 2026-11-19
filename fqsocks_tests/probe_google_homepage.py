"""Tunnel smoke test: fetch the Google homepage through the VPN.

Run on the device with the app's interpreter:

    adb shell "run-as fq.router2 sh -c 'cd /data/data/fq.router2 && \
        PYTHONHOME=... PYTHONPATH=... ./python/bin/python probe_google_homepage.py'"

Google answers a bare GET of https://www.google.com/ with a 302 into a
regional homepage (google.com.hk on this network), so the test follows up
to MAX_REDIRECTS hops and calls it a pass only when the final response is a
200 that actually contains the search form. Without that the check would
"pass" on a redirect stub that tells you nothing about whether the tunnel
carries real payload.
"""

import socket
import ssl
import sys
import time

START_HOST = 'www.google.com'
START_PATH = '/'
MAX_REDIRECTS = 6
TIMEOUT = 25
MAX_BODY = 800000

UA = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
      '(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36')


def fetch(host, path, port):
    started_at = time.time()
    sock = socket.create_connection((host, port), timeout=TIMEOUT)
    sock.settimeout(TIMEOUT)
    if 443 == port:
        context = ssl.create_default_context()
        sock = context.wrap_socket(sock, server_hostname=host)
    request = ('GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n'
               'User-Agent: %s\r\n'
               'Accept: text/html,application/xhtml+xml\r\n'
               'Accept-Language: en-US,en;q=0.9\r\n\r\n') % (path, host, UA)
    sock.sendall(request.encode('utf-8'))
    chunks = []
    total = 0
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > MAX_BODY:
            break
    sock.close()
    raw = b''.join(chunks)
    head, _, body = raw.partition(b'\r\n\r\n')
    lines = head.split(b'\r\n')
    status = lines[0].decode('latin1') if lines else ''
    location = ''
    for line in lines[1:]:
        if line.lower().startswith(b'location:'):
            location = line.split(b':', 1)[1].strip().decode('latin1')
    return {
        'status': status,
        'location': location,
        'body': body,
        'bytes': len(raw),
        'seconds': time.time() - started_at,
    }


def split_location(location):
    """Split a Location header into (host, path, port) with the right scheme."""
    if location.startswith('http://'):
        rest = location[len('http://'):]
        port = 80
    elif location.startswith('https://'):
        rest = location[len('https://'):]
        port = 443
    else:
        # relative redirect: keep the current host/scheme
        return None, location if location.startswith('/') else '/' + location, None
    host, _, tail = rest.partition('/')
    return host, '/' + tail, port


def title_of(body):
    lowered = body.lower()
    if b'<title>' not in lowered:
        return ''
    start = lowered.index(b'<title>') + len(b'<title>')
    end = lowered.find(b'</title>', start)
    if end <= start:
        return ''
    return body[start:end].decode('utf-8', 'replace').strip()


def has_search_box(body):
    return b'name="q"' in body or b'name=q' in body or b'action="/search"' in body


def main():
    host, path, port = START_HOST, START_PATH, 443
    hops = []
    result = None
    for hop in range(MAX_REDIRECTS):
        result = fetch(host, path, port)
        hops.append((host + path, result['status'], result['seconds'],
                     result['bytes'], title_of(result['body'])))
        if '200' in result['status']:
            break
        if not result['location']:
            break
        next_host, next_path, next_port = split_location(result['location'])
        if next_host is None:
            next_host = host
        if next_port is None:
            next_port = port
        host, path, port = next_host, next_path, next_port

    for index, (url, status, seconds, size, title) in enumerate(hops):
        print('  hop%d %-58s %-24s %5.2fs %7dB title=%r'
              % (index, url, status, seconds, size, title))

    if result is None:
        print('FAIL: no response at all')
        return 1

    ok = ('200' in result['status']) and has_search_box(result['body'])
    total_seconds = sum(hop[2] for hop in hops)
    print('')
    print('  final    : %s' % result['status'])
    print('  search   : %s' % has_search_box(result['body']))
    print('  body     : %d bytes' % len(result['body']))
    print('  total    : %.2fs over %d hop(s)' % (total_seconds, len(hops)))
    print('  RESULT   : %s' % ('GOOGLE HOMEPAGE OK' if ok else 'GOOGLE HOMEPAGE FAIL'))
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
