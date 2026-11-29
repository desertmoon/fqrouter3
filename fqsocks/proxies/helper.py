import os
import json
import time
import socket
import struct
import logging
import tempfile

import gevent
from gevent import subprocess

from .direct import Proxy
from .. import networking


LOGGER = logging.getLogger(__name__)

# Name of the native sidecar built from fqrouter/proxy-tools. It hosts an
# in-process xray-core instance that speaks VLESS and Hysteria2 on our behalf:
# neither protocol can be implemented in Python 2 (QUIC, TLS 1.3, REALITY).
HELPER_NAME = 'fqproxy-helper'
# Public resolvers reachable from a mainland mobile network. Used when neither
# the config nor the dns handler can name a working upstream: Android gives an
# app process no usable /etc/resolv.conf (it points at [::1]:53), so without an
# explicit list the helper can not resolve any node host at all.
DEFAULT_DNS_SERVERS = ['223.5.5.5:53', '119.29.29.29:53', '114.114.114.114:53',
                       '8.8.8.8:53', '1.1.1.1:53']

# The sidecar writes its result here once the xray instance is serving.
READY_TIMEOUT = 20

# How long a SOCKS5 handshake may take before the proxy is considered broken.
HANDSHAKE_TIMEOUT = 5
# Seconds to wait for the first byte back through the tunnel. Tunnelled
# requests are much slower to warm up than direct ones.
FIRST_BYTE_TIMEOUT = 20


def find_helper(config=None):
    """Locate the sidecar binary.

    The payload ships it in PROXY_TOOLS_DIR (see android/prepare-payload.py),
    which is a sibling of the python/ directory the manager runs from, so the
    search walks up from this file instead of hardcoding an absolute path.
    """
    if config:
        configured = (config.get('proxy_helper') or {}).get('path')
        if configured:
            return configured

    env_path = os.environ.get('FQPROXY_HELPER')
    if env_path:
        return env_path

    directory = os.path.dirname(os.path.abspath(__file__))
    for _ in range(8):
        candidate = os.path.join(directory, 'proxy-tools', HELPER_NAME)
        if os.path.isfile(candidate):
            return candidate
        parent = os.path.dirname(directory)
        if parent == directory:
            break
        directory = parent

    return None


class ProxyHelper(object):
    """Owns the single fqproxy-helper process shared by all VLESS/HY2 proxies."""

    def __init__(self, config):
        self.config = config
        self.process = None
        self.entries = None
        self.ports = {}
        self.base_dir = None
        self.request_path = None
        self.ready_path = None
        self.log_file = None

    def ensure_started(self, entries):
        """Start the sidecar, or reuse it when the configuration is unchanged.

        Returns a dict of proxy id -> loopback port. Proxies that the sidecar
        could not bring up are simply absent from the result.
        """
        if self.process is not None and self.process.poll() is None:
            if self.entries == entries:
                return self.ports
            LOGGER.info('proxy configuration changed, restarting %s' % HELPER_NAME)
            self.stop()

        return self.start(entries)

    def dns_servers(self):
        """Upstream resolvers the helper should use instead of the system one.

        Android gives an app process no working /etc/resolv.conf (it is a stub
        pointing at [::1]:53), so Go's own resolver gets "connection refused"
        for every name and no node can be reached. The manager's fqdns handler
        knows which servers actually answer, so reuse its list when available.
        """
        for key in ('dns_upstreams', 'upstreams'):
            servers = (self.config.get('proxy_helper') or {}).get(key)
            if servers:
                return list(servers)
        try:
            from .. import networking
            dns_handler = getattr(networking, 'DNS_HANDLER', None)
            upstreams = getattr(dns_handler, 'upstreams', None) if dns_handler else None
            if upstreams:
                # fqdns stores them as ('udp'|'tcp', ip, port) tuples
                servers = []
                for upstream in upstreams:
                    if isinstance(upstream, (tuple, list)) and 3 == len(upstream):
                        servers.append('%s:%s' % (upstream[1], upstream[2]))
                    elif upstream:
                        servers.append(str(upstream))
                if servers:
                    return servers
        except Exception:
            LOGGER.exception('failed to read dns upstreams from the dns handler')
        return list(DEFAULT_DNS_SERVERS)

    def helper_env(self):
        """Environment for the helper process.

        Go's crypto/x509 has no built-in root store on Android, so the helper
        would reject every Cloudflare-fronted (wss://) node with "certificate
        signed by unknown authority". Point it at the CA bundle that ships with
        the payload; fall back to the system paths when it is missing.
        """
        env = dict(os.environ)
        try:
            # <payload>/fqsocks/proxies/helper.py -> <payload>, whose
            # python/ subdirectory holds the runtime and its CA bundle.
            payload_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            python_home = env.get('PYTHONHOME') or os.path.join(payload_root, 'python')
            cert_file = os.path.join(python_home, 'etc', 'tls', 'cert.pem')
            cert_dir = os.path.join(python_home, 'etc', 'tls', 'certs')
            if os.path.isfile(cert_file):
                env['SSL_CERT_FILE'] = cert_file
            if os.path.isdir(cert_dir):
                env['SSL_CERT_DIR'] = cert_dir
        except Exception:
            LOGGER.exception('failed to locate the CA bundle for %s' % HELPER_NAME)
        return env

    def start(self, entries):
        path = find_helper(self.config)
        if not path:
            LOGGER.fatal('can not find %s, VLESS/Hysteria2 proxies are disabled' % HELPER_NAME)
            return {}

        request = {
            'vpn': self.is_vpn_mode(),
            'bind_address': self.bind_address() or '',
            'log_level': (self.config.get('proxy_helper') or {}).get('log_level') or 'warning',
            'log_file': self.log_file_path(),
            'dns': self.dns_servers(),
            'proxies': entries,
        }
        self.request_path, self.ready_path = self.allocate_files()
        try:
            with open(self.request_path, 'w') as f:
                json.dump(request, f)
        except (IOError, OSError):
            LOGGER.exception('failed to write %s' % self.request_path)
            return {}

        LOGGER.info('starting %s with %s proxies' % (HELPER_NAME, len(entries)))
        try:
            log = open(self.log_file_path(), 'a')
        except (IOError, OSError):
            log = None
        try:
            self.process = subprocess.Popen(
                [path, '--request=' + self.request_path, '--ready=' + self.ready_path],
                stdout=log, stderr=log, close_fds=True, env=self.helper_env())
        except (OSError, ValueError):
            LOGGER.exception('failed to start %s at %s' % (HELPER_NAME, path))
            return {}
        finally:
            if log is not None:
                log.close()

        self.entries = entries
        self.ports = self.wait_ready()
        return self.ports

    def wait_ready(self):
        deadline = time.time() + READY_TIMEOUT
        while time.time() < deadline:
            gevent.sleep(0.1)
            if self.process.poll() is not None:
                LOGGER.fatal('%s exited with %s' % (HELPER_NAME, self.process.returncode))
                return {}
            ready = self.read_ready()
            if ready is None:
                continue
            if ready.get('error'):
                LOGGER.fatal('%s failed: %s' % (HELPER_NAME, ready['error']))
                return {}
            ports = {}
            for proxy_id, info in (ready.get('proxies') or {}).items():
                if info.get('error'):
                    LOGGER.error('proxy %s failed: %s' % (proxy_id, info['error']))
                    continue
                ports[proxy_id] = info['port']
            LOGGER.info('%s ready on %s' % (HELPER_NAME, ports))
            return ports
        LOGGER.fatal('%s did not become ready in %s seconds' % (HELPER_NAME, READY_TIMEOUT))
        return {}

    def read_ready(self):
        try:
            with open(self.ready_path) as f:
                return json.load(f)
        except (IOError, OSError, ValueError):
            return None

    def stop(self):
        if self.process is not None and self.process.poll() is None:
            try:
                self.process.terminate()
                if not self.wait_for_exit(5):
                    self.process.kill()
                    self.wait_for_exit(5)
            except Exception:
                try:
                    self.process.kill()
                except Exception:
                    pass
        self.process = None
        self.entries = None
        self.ports = {}

    def wait_for_exit(self, timeout):
        """Popen.wait() has no timeout argument on Python 2, poll instead."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.process.poll() is not None:
                return True
            gevent.sleep(0.05)
        return self.process.poll() is not None

    def is_vpn_mode(self):
        """Detect whether manager/vpn.py replaced the socket factory.

        In VPN mode the helper must obtain its sockets from Android's
        VpnService (through fdsock2), otherwise its own traffic would be routed
        back into the TUN device and loop forever.
        """
        configured = (self.config.get('proxy_helper') or {}).get('vpn')
        if configured is not None:
            return bool(configured)
        return networking.SPI.get('create_tcp_socket') is not networking._create_tcp_socket

    def bind_address(self):
        """Source address the helper must bind every socket to, if any.

        Root mode has no VpnService, so the manager instead installs an
        iptables rule that DNATs all outbound TCP into the local transparent
        gateway -- excluding only traffic whose source is the loopback alias
        (``--outbound-ip``, 10.1.2.3). A helper socket that binds that address
        escapes the redirect; one that does not would send its own node
        handshakes back into fqsocks and loop.
        """
        if self.is_vpn_mode():
            return None
        return getattr(networking, 'OUTBOUND_IP', None) or None

    def log_file_path(self):
        if self.log_file:
            return self.log_file
        directory = self.base_directory()
        try:
            handle = tempfile.NamedTemporaryFile(
                prefix='fqproxy-helper-', suffix='.log', delete=False, dir=directory)
            handle.close()
            self.log_file = handle.name
        except (IOError, OSError):
            self.log_file = os.path.join(self.base_directory(), 'fqproxy-helper.log')
        return self.log_file

    def base_directory(self):
        if self.base_dir:
            return self.base_dir
        config_file = self.config.get('config_file')
        candidates = []
        if config_file:
            candidates.append(os.path.dirname(config_file) or '.')
        # tempfile.gettempdir() raises when TMPDIR points at a directory that
        # does not exist yet (Android: the app's TMPDIR is created lazily), so
        # probe the usual locations instead of asking the tempfile module.
        candidates.extend([os.environ.get('TMPDIR'), '/tmp', '/data/local/tmp'])
        for candidate in candidates:
            if not candidate:
                continue
            try:
                if not os.path.isdir(candidate):
                    os.makedirs(candidate)
            except (IOError, OSError):
                continue
            if os.path.isdir(candidate) and os.access(candidate, os.W_OK):
                self.base_dir = candidate
                return candidate
        self.base_dir = os.path.dirname(os.path.abspath(__file__))
        return self.base_dir

    def allocate_files(self):
        directory = self.base_directory()
        request_path = os.path.join(directory, 'fqproxy-helper-request.json')
        ready_path = os.path.join(directory, 'fqproxy-helper-ready.json')
        try:
            if os.path.exists(ready_path):
                os.remove(ready_path)
        except OSError:
            pass
        return request_path, ready_path


class HelperProxy(Proxy):
    """A proxy whose traffic is tunnelled by the sidecar over a loopback port.

    fqsocks sees a plain TCP upstream: we connect to 127.0.0.1:<local_port> and
    speak SOCKS5 to it. Everything protocol specific happens inside xray-core.
    """

    def __init__(self, proxy_host, proxy_port, helper, priority=0, local_port=None, **ignore):
        super(HelperProxy, self).__init__()
        self.proxy_host = proxy_host
        if not self.proxy_host:
            self.died = True
        self.proxy_port = int(proxy_port)
        self.helper = helper
        self.local_port = local_port
        self.priority = priority
        if self.local_port:
            gevent.spawn(self.test_latency)

    def test_latency(self):
        gevent.sleep(5)
        elapsed_time = 0
        try:
            for i in range(2):
                gevent.sleep(1)
                begin_at = time.time()
                sock = networking.create_tcp_socket('127.0.0.1', self.local_port, 5)
                try:
                    sock.settimeout(HANDSHAKE_TIMEOUT)
                    socks5_connect(sock, 'www.google.com', 80)
                finally:
                    sock.close()
                elapsed_time += time.time() - begin_at
        except Exception:
            LOGGER.info('%s is not reachable, recording a penalty' % self)
            self.record_latency(10)
            self.increase_failed_time()
            return
        LOGGER.info('%s => %s' % (self.proxy_ip, elapsed_time))
        self.record_latency(elapsed_time)

    def do_forward(self, client):
        if not self.local_port:
            client.fall_back(reason='%s was not started' % self.public_name,
                             delayed_penalty=self.increase_failed_time)
        begin_at = time.time()
        try:
            upstream_sock = client.create_tcp_socket('127.0.0.1', self.local_port, 5)
        except Exception:
            LOGGER.exception('%s can not connect to its local port %s' % (self, self.local_port))
            self.record_latency(10)
            client.fall_back(reason='can not connect to proxy', delayed_penalty=self.increase_failed_time)

        # Prefer the domain name over the already-resolved IP: the local
        # resolver is subject to DNS poisoning on a censored network, so an IP
        # we resolved here may not be the real address of the site. Handing the
        # name to the far end lets the proxy resolve it in a clean environment.
        dst_host = client.host or client.dst_ip
        try:
            upstream_sock.settimeout(HANDSHAKE_TIMEOUT)
            socks5_connect(upstream_sock, dst_host, client.dst_port)
            upstream_sock.settimeout(None)
        except Exception:
            LOGGER.exception('%s failed to connect to %s:%s' % (self, client.dst_ip, client.dst_port))
            upstream_sock.close()
            self.record_latency(10)
            client.fall_back(reason='can not establish tunnel', delayed_penalty=self.increase_failed_time)

        if client.peeked_data:
            counter = getattr(upstream_sock, 'counter', None)
            if counter is not None:
                counter.sending(len(client.peeked_data))
            upstream_sock.sendall(client.peeked_data)

        # A tunnelled request pays for the far end's own TCP + TLS handshake on
        # top of ours, and the WebSocket nodes need 2-4 seconds before the first
        # byte comes back. 5 seconds is too tight: the greenlet would time out
        # and the connection would fall back to another proxy even though the
        # tunnel was healthy.
        client.forward(
            upstream_sock, timeout=FIRST_BYTE_TIMEOUT + self.failed_times * 2,
            delayed_penalty=self.increase_failed_time if client.peeked_data else None,
            on_forward_started=lambda: self.record_latency(time.time() - begin_at))
        self.clear_failed_times()

    def is_protocol_supported(self, protocol, client=None):
        return True

    def __repr__(self):
        return '%s[%s:%s %0.2f]' % (self.__class__.__name__, self.proxy_host, self.proxy_port, self.latency)

    @property
    def public_name(self):
        # Several nodes can share one host (e.g. us.hwangliam.top:20853 and
        # :20856), so prefer the user-given node name: the proxies page keys
        # rows by public_name and would otherwise merge them into one row.
        node_name = getattr(self, 'node_name', None)
        if node_name:
            return '%s\t%s' % (self.PUBLIC_NAME, node_name)
        return '%s\t%s' % (self.PUBLIC_NAME, self.proxy_host)


def socks5_connect(sock, dst_host, dst_port):
    """Perform a SOCKS5 CONNECT on an already connected socket."""
    sock.sendall(b'\x05\x01\x00')
    response = recv_exactly(sock, 2)
    if response != b'\x05\x00':
        raise socket.error('socks5: proxy rejected no-auth method: %r' % response)

    if is_ip(dst_host):
        request = b'\x05\x01\x00\x01' + socket.inet_aton(dst_host)
    else:
        request = b'\x05\x01\x00\x03' + bytes([len(dst_host)]) + dst_host.encode('utf-8')
    request += struct.pack('>H', int(dst_port))
    sock.sendall(request)

    head = recv_exactly(sock, 4)
    if head[0] != 0x05 or head[1] != 0x00:
        raise socket.error('socks5: connect failed with reply %r' % head[1])

    address_type = head[3]
    if address_type == 1:
        recv_exactly(sock, 4 + 2)
    elif address_type == 3:
        length = recv_exactly(sock, 1)[0]
        recv_exactly(sock, length + 2)
    elif address_type == 4:
        recv_exactly(sock, 16 + 2)
    else:
        raise socket.error('socks5: unknown address type %s' % address_type)


def recv_exactly(sock, count):
    data = b''
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise socket.error('socks5: connection closed by proxy')
        data += chunk
    return data


def is_ip(host):
    try:
        socket.inet_aton(host)
        return True
    except socket.error:
        return False
