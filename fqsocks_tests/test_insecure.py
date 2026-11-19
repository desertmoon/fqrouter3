"""Verify the `insecure` flag reaches xray.

xray removed the JSON `allowInsecure` option, so the helper patches the built
protobuf instead. That patch is easy to get wrong (TypedMessage.GetInstance()
returns a fresh copy every time), and the failure only shows up as
"x509: certificate signed by unknown authority" at connect time, so exercise it
against the self-signed test server.
"""
import json
import os
import socket
import subprocess
import sys
import time

BASE = '/tmp/fqtest_insecure'
HELPER = os.environ.get('FQPROXY_HELPER', '/tmp/fqproxy-helper')
SERVER_PORT = 18444
DST_IP = socket.gethostbyname('example.com')

if not os.path.isdir(BASE):
    os.makedirs(BASE)


def run_helper(proxy):
    request_path = os.path.join(BASE, 'request.json')
    ready_path = os.path.join(BASE, 'ready.json')
    log_path = os.path.join(BASE, 'helper.log')
    if os.path.exists(ready_path):
        os.remove(ready_path)
    with open(request_path, 'w') as f:
        json.dump({'vpn': False, 'log_level': 'debug', 'log_file': log_path,
                   'proxies': [proxy]}, f)
    process = subprocess.Popen([HELPER, '--request=' + request_path,
                                '--ready=' + ready_path])
    deadline = time.time() + 20
    while time.time() < deadline:
        time.sleep(0.1)
        if os.path.exists(ready_path):
            try:
                with open(ready_path) as f:
                    ready = json.load(f)
            except ValueError:
                continue
            return process, ready
        if process.poll() is not None:
            raise AssertionError('helper exited with %s' % process.returncode)
    process.kill()
    raise AssertionError('helper did not become ready')


def http_get(port):
    sock = socket.create_connection(('127.0.0.1', port), 10)
    try:
        sock.sendall(b'\x05\x01\x00')
        assert sock.recv(2) == b'\x05\x00'
        sock.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(DST_IP) + b'\x00\x50')
        reply = sock.recv(10)
        assert reply[0:2] == b'\x05\x00', repr(reply)
        sock.sendall(b'GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n')
        chunks = []
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
        return b''.join(chunks)
    finally:
        sock.close()


def base_proxy(**overrides):
    proxy = {
        'id': 'h1',
        'type': 'hysteria2',
        'host': '127.0.0.1',
        'port': SERVER_PORT,
        'password': 'testpass',
        'sni': 'example.com',
    }
    proxy.update(overrides)
    return proxy


# 1. without the flag the self-signed certificate must be rejected
process, ready = run_helper(base_proxy())
port = ready['proxies']['h1']['port']
try:
    response = http_get(port)
    raise AssertionError('expected the self-signed certificate to be rejected, got %r'
                         % response.split(b'\r\n')[0])
except (socket.error, socket.timeout, AssertionError) as e:
    if isinstance(e, AssertionError) and 'expected' in str(e):
        raise
    with open(os.path.join(BASE, 'helper.log')) as f:
        log = f.read()
    assert 'certificate signed by unknown authority' in log, log[-2000:]
    print('insecure=absent -> rejected: certificate signed by unknown authority')
finally:
    process.terminate()
    process.wait()

# 2. with the flag the patch must make the connection succeed
process, ready = run_helper(base_proxy(insecure=True))
port = ready['proxies']['h1']['port']
try:
    response = http_get(port)
    first_line = response.split(b'\r\n')[0].decode('utf-8', 'replace')
    print('insecure=true -> %s' % first_line)
    assert '200' in first_line, response[:200]
finally:
    process.terminate()
    process.wait()

print('ALL TESTS PASSED')
