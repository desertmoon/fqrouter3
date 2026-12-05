import logging
import sys
import socket
import errno
import select
import random
import re
import math
import traceback
import time
import contextlib
import fqdns.fqdns as fqdns
import ssl
from urllib import parse as urlparse
import gevent
import dpkt
from .. import networking
from .. import stat
from .. import tls
from ..proxies.http_try import recv_and_parse_request
from ..proxies.http_try import NotHttp
from ..proxies.http_try import HTTP_TRY_PROXY
from ..proxies.http_try import TCP_SCRAMBLER
from ..proxies.google_http_try import GOOGLE_SCRAMBLER
from ..proxies.google_http_try import HTTPS_ENFORCER
from ..proxies.tcp_smuggler import TCP_SMUGGLER
from ..proxies.http_relay import HttpRelayProxy
from ..proxies.http_connect import HttpConnectProxy
from ..proxies import direct
from ..proxies.goagent import GoAgentProxy
from ..proxies.dynamic import DynamicProxy
from ..proxies.dynamic import proxy_types
from ..proxies.shadowsocks import ShadowSocksProxy
from ..proxies.ssh import SshProxy
from ..proxies.helper import ProxyHelper
from ..proxies.vless import VlessProxy
from ..proxies.vmess import VmessProxy
from ..proxies.hysteria2 import Hysteria2Proxy
from .. import us_ip
from .. import lan_ip
from .. import china_ip
from ..proxies.direct import DIRECT_PROXY
from ..proxies.direct import NONE_PROXY
from ..proxies.https_try import HTTPS_TRY_PROXY
from .. import ip_substitution
from .. import config_file
import os.path

TLS1_1_VERSION = 0x0302
RE_HTTP_HOST = re.compile(b'Host: (.+)\r\n')
LOGGER = logging.getLogger(__name__)
HTTP_GET_USER_AGENT = 'fqrouter3/3.0.0'
# How many proxies http_get_via_proxy() may try before giving up.
HTTP_GET_MAX_CANDIDATES = 3
# Remembers which proxy answered so the next call can skip the dead ones.
last_http_get_proxy_id = None

proxies = []
dns_polluted_at = 0
# Server pinned by the user as the default; None means "pick by latency".
default_proxy_id = None
china_shortcut_enabled = True
direct_access_enabled = True
tcp_scrambler_enabled = True
google_scrambler_enabled = True
prefers_private_proxy = False
https_enforcer_enabled = True
goagent_public_servers_enabled = False
ss_public_servers_enabled = False
last_refresh_started_at = -1
refresh_timestamps = []
goagent_group_exhausted = False
proxy_helper = None
force_us_ip = False
on_clear_states = None
preferred_proxies = {} # (dst_ip, dst_port) => proxy


class ProxyClient(object):
    def __init__(self, downstream_sock, src_ip, src_port, dst_ip, dst_port):
        super(ProxyClient, self).__init__()
        self.downstream_sock = downstream_sock
        self.downstream_rfile = downstream_sock.makefile('rb', 8192)
        self.downstream_wfile = downstream_sock.makefile('wb', 0)
        self.forward_started = False
        self.resources = [self.downstream_sock, self.downstream_rfile, self.downstream_wfile]
        self.src_ip = src_ip
        self.src_port = src_port
        self.dst_ip = dst_ip
        self.dst_port = dst_port
        self.peeked_data = b''
        self.host = ''
        self.protocol = None
        self.tried_proxies = {}
        self.forwarding_by = None
        self.us_ip_only = force_us_ip
        self.delayed_penalties = []
        self.ip_substituted = False

    def create_tcp_socket(self, server_ip, server_port, connect_timeout):
        upstream_sock = networking.create_tcp_socket(server_ip, server_port, connect_timeout)
        upstream_sock.counter = stat.opened(upstream_sock, self.forwarding_by, self.host, self.dst_ip)
        self.resources.append(upstream_sock)
        self.resources.append(upstream_sock.counter)
        return upstream_sock

    def add_resource(self, res):
        self.resources.append(res)

    def forward(self, upstream_sock, timeout=7, after_started_timeout=360, encrypt=None, decrypt=None,
                delayed_penalty=None, on_forward_started=None):

        if self.forward_started:
            if self.dst_port in [5228, 8883]: # Google Service and MQTT
                upstream_sock.settimeout(None)
            else: # More than 5 minutes
                upstream_sock.settimeout(after_started_timeout)
        else:
            upstream_sock.settimeout(timeout)
        self.downstream_sock.settimeout(None)

        def from_upstream_to_downstream():
            try:
                while True:
                    data = upstream_sock.recv(8192)
                    upstream_sock.counter.received(len(data))
                    if data:
                        if not self.forward_started:
                            self.forward_started = True
                            if self.dst_port in [5228, 8883]: # Google Service and MQTT
                                upstream_sock.settimeout(None)
                            else: # More than 5 minutes
                                upstream_sock.settimeout(after_started_timeout)
                            self.apply_delayed_penalties()
                            if on_forward_started:
                                on_forward_started()
                        if decrypt:
                            data = decrypt(data)
                        self.downstream_sock.sendall(data)
                    else:
                        return
            except socket.error:
                return
            except gevent.GreenletExit:
                return
            except:
                LOGGER.exception('forward u2d failed')
                return sys.exc_info()[1]

        def from_downstream_to_upstream():
            try:
                while True:
                    data = self.downstream_sock.recv(8192)
                    if data:
                        if encrypt:
                            data = encrypt(data)
                        upstream_sock.counter.sending(len(data))
                        upstream_sock.sendall(data)
                    else:
                        return
            except socket.error:
                return
            except gevent.GreenletExit:
                return
            except:
                LOGGER.exception('forward d2u failed')
                return sys.exc_info()[1]
            finally:
                upstream_sock.close()

        u2d = gevent.spawn(from_upstream_to_downstream)
        d2u = gevent.spawn(from_downstream_to_upstream)
        try:
            for greenlet in gevent.iwait([u2d, d2u]):
                e = greenlet.get()
                if e:
                    raise e
                break
            try:
                upstream_sock.close()
            except:
                pass
            if not self.forward_started:
                self.fall_back(reason='forward does not receive any response', delayed_penalty=delayed_penalty)
        finally:
            try:
                u2d.kill()
            except:
                pass
            try:
                d2u.kill()
            except:
                pass

    def apply_delayed_penalties(self):
        if self.delayed_penalties:
            LOGGER.info('[%s] apply delayed penalties' % repr(self))
        for delayed_penalty in self.delayed_penalties:
            try:
                delayed_penalty()
            except:
                LOGGER.exception('failed to apply delayed penalty: %s' % delayed_penalty)


    def close(self):
        for res in self.resources:
            try:
                res.close()
            except:
                pass

    def fall_back(self, reason, delayed_penalty=None, silently=False):
        if self.forward_started:
            LOGGER.fatal('[%s] fall back can not happen after forward started:\n%s' %
                         (repr(self), traceback.format_stack()))
            raise Exception('!!! fall back can not happen after forward started !!!')
        if delayed_penalty:
            self.delayed_penalties.append(delayed_penalty)
        raise ProxyFallBack(reason, silently=silently)

    def dump_proxies(self):
        LOGGER.info('dump proxies: %s' % [p for p in proxies if not p.died])

    def has_tried(self, proxy):
        if proxy in self.tried_proxies:
            return True
        if isinstance(proxy, DynamicProxy):
            proxy = proxy.delegated_to
        if self.us_ip_only:
            if hasattr(proxy, 'proxy_ip') and not us_ip.is_us_ip(proxy.proxy_ip):
                LOGGER.info('skip %s' % proxy.proxy_ip)
                return True
        return proxy in self.tried_proxies

    def __repr__(self):
        description = '%s:%s => %s:%s' % (self.src_ip, self.src_port, self.dst_ip, self.dst_port)
        if self.host:
            description = '%s %s' % (description, self.host)
        if self.forwarding_by:
            description = '%s %s' % (description, repr(self.forwarding_by))
        return description


class ProxyFallBack(Exception):
    def __init__(self, reason, silently):
        super(ProxyFallBack, self).__init__(reason)
        self.reason = reason
        self.silently = silently


ProxyClient.ProxyFallBack = ProxyFallBack


def handle_client(client):
    if goagent_group_exhausted:
        gevent.spawn(load_more_goagent_proxies)
    try:
        if LOGGER.isEnabledFor(logging.DEBUG):
            LOGGER.debug('[%s] downstream connected' % repr(client))
        pick_proxy_and_forward(client)
        if LOGGER.isEnabledFor(logging.DEBUG):
            LOGGER.debug('[%s] done' % repr(client))
    except NoMoreProxy:
        if HTTP_TRY_PROXY.host_slow_detection_enabled and client.host in HTTP_TRY_PROXY.host_slow_list:
            LOGGER.critical('!!! disable host slow detection !!!')
            HTTP_TRY_PROXY.host_slow_list.clear()
            HTTP_TRY_PROXY.host_slow_detection_enabled = False
        return
    except:
        err_msg = str(sys.exc_info()[1])
        if 'ascii' in err_msg or LOGGER.isEnabledFor(logging.DEBUG):
            LOGGER.exception('[%s] done with error' % repr(client))
        else:
            LOGGER.exception('[%s] done with error: %s' % (repr(client), err_msg))
    finally:
        client.close()


def pick_proxy_and_forward(client):
    global dns_polluted_at
    if lan_ip.is_lan_ip(client.dst_ip):
        try:
            DIRECT_PROXY.forward(client)
        except ProxyFallBack:
            pass
        return
    if client.dst_ip in fqdns.WRONG_ANSWERS:
        LOGGER.error('[%s] destination is GFW wrong answer' % repr(client))
        dns_polluted_at = time.time()
        NONE_PROXY.forward(client)
        return
    if china_shortcut_enabled and is_china_dst(client):
        try:
            DIRECT_PROXY.forward(client)
        except ProxyFallBack:
            pass
        return
    peek_data(client)
    # Private proxy lists can be long and contain unreachable nodes; give each
    # connection a few more chances before giving up on it.
    for i in range(6):
        try:
            proxy = pick_proxy(client)
        except NotHttp:
            return # give up
        if not proxy:
            raise NoMoreProxy()
        if 'DIRECT' in proxy.flags:
            LOGGER.debug('[%s] picked proxy: %s' % (repr(client), repr(proxy)))
        else:
            LOGGER.info('[%s] picked proxy: %s' % (repr(client), repr(proxy)))
        try:
            proxy.forward(client)
            return
        except ProxyFallBack as e:
            if not e.silently:
                LOGGER.error('[%s] fall back to other proxy due to %s: %s' % (repr(client), e.reason, repr(proxy)))
            client.tried_proxies[proxy] = e.reason
        except NotHttp:
            return # give up
    raise NoMoreProxy()


def is_china_dst(client):
    if china_ip.is_china_ip(client.dst_ip):
        return True
    if client.host and fqdns.is_china_domain(client.host):
        return True
    return False


def recv_tls_record(client):
    # A modern TLS 1.3 ClientHello is bigger than one TCP segment: hybrid
    # post-quantum key shares push it past 1500 bytes. If only the first
    # segment is peeked, dpkt raises NeedData, the SNI is never extracted, and
    # the connection is then forwarded to an IP that came from the local (and
    # possibly poisoned) resolver instead of to the real host name. Read the
    # whole first record so analyze_protocol can see the SNI extension.
    peeked = client.peeked_data
    if len(peeked) < 5 or 0x16 != peeked[0]:
        return
    record_length = (peeked[3] << 8) | peeked[4]
    if record_length <= 0 or record_length > 16384:
        return
    wanted = min(5 + record_length, 65536)
    try:
        while len(client.peeked_data) < wanted:
            more = client.downstream_sock.recv(8192)
            if not more:
                break
            client.peeked_data += more
    except (socket.timeout, OSError):
        # Better to analyse a truncated record than to lose the connection.
        pass


def peek_data(client):
    if not client.peeked_data:
        ins, _, errors = select.select([client.downstream_sock], [], [client.downstream_sock], 0.1)
        if errors:
            LOGGER.error('[%s] peek data failed' % repr(client))
            return DIRECT_PROXY
        if not ins:
            if LOGGER.isEnabledFor(logging.DEBUG):
                LOGGER.debug('[%s] peek data timed out' % repr(client))
        else:
            client.peeked_data = client.downstream_sock.recv(8192)
    recv_tls_record(client)
    protocol, domain = analyze_protocol(client.peeked_data)
    if LOGGER.isEnabledFor(logging.DEBUG):
        LOGGER.debug('[%s] analyzed traffic: %s %s' % (repr(client), protocol, domain))
    client.host = domain
    client.protocol = protocol
    if 'UNKNOWN' == client.protocol:
        if client.dst_port == 80:
            client.protocol = 'HTTP'
        elif client.dst_port == 443:
            client.protocol = 'HTTPS'


class NoMoreProxy(Exception):
    pass


def on_proxy_died(proxy):
    if isinstance(proxy, DynamicProxy):
        proxy = proxy.delegated_to
    else:
        return
    if isinstance(proxy, GoAgentProxy):
        gevent.spawn(load_more_goagent_proxies)
direct.on_proxy_died = on_proxy_died


def load_more_goagent_proxies():
    global goagent_group_exhausted
    global last_refresh_started_at
    if time.time() - last_refresh_started_at < get_refresh_interval():
        return
    last_refresh_started_at = time.time()
    goagent_groups = {}
    for proxy in proxies:
        if proxy.died:
            continue
        if isinstance(proxy, DynamicProxy):
            proxy = proxy.delegated_to
        else:
            continue
        if isinstance(proxy, GoAgentProxy):
            proxy.query_version()
            if proxy.died:
                continue
            goagent_groups.setdefault(proxy.group, set()).add(proxy.appid)
    if goagent_group_exhausted:
        goagent_groups.setdefault(goagent_group_exhausted, set())
    for group, appids in goagent_groups.items():
        LOGGER.critical('current %s appids count: %s' % (group, len(appids)))
        if len(appids) < 3:
            goagent_group_exhausted = group
            config = config_file.read_config()
            if len(proxies) < 50 and goagent_public_servers_enabled:
                load_public_proxies({
                    'source': config['public_servers']['source'],
                    'goagent_enabled': True
                })
            refresh_proxies(force=True)
            return
    goagent_group_exhausted = False


def pick_proxy(client):
    picks_public = None
    if not direct_access_enabled:
        picks_public = False
    if not china_shortcut_enabled:
        picks_public = False
    if client.protocol == 'HTTP':
        return pick_preferred_private_proxy(client) or \
               pick_http_try_proxy(client) or \
               pick_tcp_smuggler(client) or \
               pick_proxy_supports(client, picks_public)
    elif client.protocol == 'HTTPS':
        return pick_preferred_private_proxy(client) or \
               pick_https_try_proxy(client) or \
               pick_proxy_supports(client, picks_public)
    else:
        return pick_preferred_private_proxy(client) or DIRECT_PROXY


def pick_preferred_private_proxy(client):
    if prefers_private_proxy:
        return pick_proxy_supports(client, picks_public=False)
    else:
        return None


def analyze_protocol(peeked_data):
    try:
        match = RE_HTTP_HOST.search(peeked_data)
        if match:
            return 'HTTP', match.group(1).strip().decode('utf-8', 'replace')
        try:
            # dpkt >= 1.9 renamed SSL3 to TLS and the version constants to *_V
            tls = getattr(dpkt.ssl, 'TLS', None) or dpkt.ssl.SSL3
            record = tls(peeked_data)
        except dpkt.NeedData:
            return 'UNKNOWN', ''
        versions = tuple(getattr(dpkt.ssl, name, 0) for name in
                         ('SSL3_V', 'TLS1_V', 'TLS11_V', 'TLS12_V'))
        if getattr(record, 'version', None) in versions:
            return 'HTTPS', parse_sni_domain(peeked_data).strip()
    except:
        LOGGER.exception('failed to analyze protocol')
    return 'UNKNOWN', ''


def parse_sni_domain(data):
    domain = ''
    try:
        # Extract SNI from a ClientHello, quick and dirty. The character class
        # must include the hyphen: YouTube serves video from hosts like
        # rr1---sn-npoeenek.googlevideo.com, and dropping those characters
        # leaves no match at all, so the name is lost and the connection is
        # then forwarded to an IP that came from the local (poisoned) resolver.
        domain = next(m.group(2).decode('utf-8', 'replace')
                      for m in re.finditer(rb'\x00\x00(.)([\w\.\-]{4,255})', data)
                      if ord(m.group(1)) == len(m.group(2)))
    except StopIteration:
        pass
    return domain


def pick_direct_proxy(client):
    return None if DIRECT_PROXY in client.tried_proxies else DIRECT_PROXY


def pick_http_try_proxy(client):
    if getattr(client, 'http_proxy_tried', False):
        return None
    try:
        if client.us_ip_only:
            return None
        if not direct_access_enabled:
            return None
        if not hasattr(client, 'is_payload_complete'): # only parse it once
            client.is_payload_complete = recv_and_parse_request(client)
        if tcp_scrambler_enabled and \
                not TCP_SMUGGLER.is_protocol_supported('HTTP', client) and \
                TCP_SCRAMBLER.is_protocol_supported('HTTP', client):
            return TCP_SCRAMBLER
        if https_enforcer_enabled and HTTPS_ENFORCER.is_protocol_supported('HTTP', client):
            return HTTPS_ENFORCER
        if google_scrambler_enabled and GOOGLE_SCRAMBLER.is_protocol_supported('HTTP', client):
            return GOOGLE_SCRAMBLER
        return HTTP_TRY_PROXY if HTTP_TRY_PROXY.is_protocol_supported('HTTP', client) else None
    finally:
        # one shot
        client.http_proxy_tried = True


def pick_tcp_smuggler(client):
    if not hasattr(client, 'is_payload_complete'): # only parse it once
        client.is_payload_complete = recv_and_parse_request(client)
    if tcp_scrambler_enabled and TCP_SMUGGLER.is_protocol_supported('HTTP', client):
        return TCP_SMUGGLER
    return None


def pick_https_try_proxy(client):
    if client.us_ip_only:
        client.tried_proxies[HTTPS_TRY_PROXY] = 'us ip only'
        return None
    if not direct_access_enabled:
        client.tried_proxies[HTTPS_TRY_PROXY] = 'direct access disabled'
        return None
    return HTTPS_TRY_PROXY if HTTPS_TRY_PROXY.is_protocol_supported('HTTPS', client) else None


def pick_proxy_supports(client, picks_public=None):
    key = (client.dst_ip, client.dst_port)
    preferred_proxy = preferred_proxies.get(key)
    if preferred_proxy and preferred_proxy not in client.tried_proxies:
        return preferred_proxy
    preferred_proxy = _pick_proxy_supports(client, picks_public)
    preferred_proxies[key] = preferred_proxy
    return preferred_proxy

def _pick_proxy_supports(client, picks_public=None):
    supported_proxies = [proxy for proxy in proxies if should_pick(proxy, client, picks_public)]
    if not supported_proxies:
        if False is not picks_public and (goagent_public_servers_enabled or ss_public_servers_enabled):
            gevent.spawn(refresh_proxies)
        return None
    # A server the user pinned wins outright: the point of pinning is that the
    # choice stops moving, so latency measurement must not override it. It is
    # only skipped when it is dead or already tried, both filtered above.
    if default_proxy_id:
        for proxy in supported_proxies:
            if proxy.proxy_id == default_proxy_id:
                return proxy
    prioritized_proxies = {}
    for proxy in supported_proxies:
        prioritized_proxies.setdefault(proxy.priority, []).append(proxy)
    highest_priority = sorted(prioritized_proxies.keys())[0]
    candidates = prioritized_proxies[highest_priority]
    # Proxies that have never been measured report latency 0, so a plain
    # ascending sort puts every untested proxy ahead of the ones we know are
    # fast. Measure first, then prefer the fastest few: untested proxies come
    # after measured ones, otherwise one dead node can win every attempt.
    measured = sorted((proxy for proxy in candidates if proxy.latency > 0),
                      key=lambda proxy: proxy.latency)
    untested = [proxy for proxy in candidates if proxy.latency <= 0]
    pool = measured[:3] if measured else untested
    if not pool:
        pool = candidates
    return random.choice(pool)


def should_pick(proxy, client, picks_public):
    if proxy.died:
        return False
    if client.has_tried(proxy):
        return False
    if not proxy.is_protocol_supported(client.protocol, client):
        return False
    if not china_shortcut_enabled and isinstance(proxy, DynamicProxy):
        return False
    if picks_public is not None:
        is_public = isinstance(proxy, DynamicProxy)
        return is_public == picks_public
    else:
        return True


def refresh_proxies(force=False):
    global proxies
    global last_refresh_started_at
    if not force:
        if last_refresh_started_at == -1: # wait for proxy directories to load
            return False
        if time.time() - last_refresh_started_at < get_refresh_interval():
            return False
    last_refresh_started_at = time.time()
    refresh_timestamps.append(time.time())
    LOGGER.info('refresh proxies: %s' % proxies)
    socks = []
    type_to_proxies = {}
    if https_enforcer_enabled:
        type_to_proxies.setdefault(HTTPS_ENFORCER.__class__, []).append(HTTPS_ENFORCER)
    for proxy in proxies:
        type_to_proxies.setdefault(proxy.__class__, []).append(proxy)
    success = True
    for proxy_type, instances in type_to_proxies.items():
        try:
            success = success and proxy_type.refresh(instances)
        except:
            LOGGER.exception('failed to refresh proxies %s' % instances)
            success = False
    for sock in socks:
        try:
            sock.close()
        except:
            pass
    LOGGER.info('%s, refreshed proxies: %s' % (success, proxies))
    return success


def get_refresh_interval():
    if not refresh_timestamps:
        return 360
    while refresh_timestamps:
        if refresh_timestamps[0] < (time.time() - 30 * 60):
            refresh_timestamps.remove(refresh_timestamps[0])
        else:
            break
    return len(refresh_timestamps) * 30 + 360


def init_private_proxies(config):
    helper_proxies = []
    for proxy_id, private_server in config['private_servers'].items():
        try:
            proxy_type = private_server.pop('proxy_type')
            if 'GoAgent' == proxy_type:
                for appid in private_server['appid'].split('|'):
                    if not appid.strip():
                        continue
                    is_rc4_enabled = False
                    is_obfuscate_enabled = False
                    if 'rc4_obfuscate' == private_server.get('goagent_options'):
                        is_rc4_enabled = True
                        is_obfuscate_enabled = True
                    elif 'rc4' == private_server.get('goagent_options'):
                        is_rc4_enabled = True
                        is_obfuscate_enabled = False
                    elif 'obfuscate' == private_server.get('goagent_options'):
                        is_rc4_enabled = False
                        is_obfuscate_enabled = True
                    proxy = GoAgentProxy(
                        appid.strip(), private_server.get('path'),
                        private_server.get('goagent_password'),
                        is_rc4_enabled=is_rc4_enabled,
                        is_obfuscate_enabled=is_obfuscate_enabled,
                        goagent_version=private_server.get('goagent_version') or 'auto')
                    proxy.proxy_id = proxy_id
                    proxies.append(proxy)
            elif 'SSH' == proxy_type:
                for i in range(private_server.get('connections_count') or 4):
                    proxy = SshProxy(
                        private_server['host'], private_server['port'],
                        private_server['username'], private_server.get('password'))
                    proxy.proxy_id = proxy_id
                    proxies.append(proxy)
            elif 'Shadowsocks' == proxy_type:
                proxy = ShadowSocksProxy(
                    private_server['host'], private_server['port'],
                    private_server['password'], private_server['encrypt_method'])
                proxy.proxy_id = proxy_id
                proxies.append(proxy)
            elif 'HTTP' == proxy_type:
                is_secured = 'SSL' == private_server.get('transport_type')
                if 'HTTP' in private_server.get('traffic_type'):
                    proxy = HttpRelayProxy(
                        private_server['host'], private_server['port'],
                        private_server['username'], private_server['password'],
                        is_secured=is_secured)
                    proxy.proxy_id = proxy_id
                    proxies.append(proxy)
                if 'HTTPS' in private_server.get('traffic_type'):
                    proxy = HttpConnectProxy(
                        private_server['host'], private_server['port'],
                        private_server['username'], private_server['password'],
                        is_secured=is_secured)
                    proxy.proxy_id = proxy_id
                    proxies.append(proxy)
            elif 'SPDY' == proxy_type:
                from ..proxies.spdy_relay import SpdyRelayProxy
                from ..proxies.spdy_connect import SpdyConnectProxy

                for i in range(private_server.get('connections_count') or 4):
                    if 'HTTP' in private_server.get('traffic_type'):
                        proxy = SpdyRelayProxy(
                            private_server['host'], private_server['port'], 'auto',
                            private_server['username'], private_server['password'])
                        proxy.proxy_id = proxy_id
                        proxies.append(proxy)
                    if 'HTTPS' in private_server.get('traffic_type'):
                        proxy = SpdyConnectProxy(
                            private_server['host'], private_server['port'], 'auto',
                            private_server['username'], private_server['password'])
                        proxy.proxy_id = proxy_id
                        proxies.append(proxy)
            elif 'VLESS' == proxy_type or 'VMess' == proxy_type or 'Hysteria2' == proxy_type:
                # These need a native sidecar (xray-core): QUIC and TLS 1.3 can
                # not be implemented here. Collect them first and start one
                # helper process for all of them below.
                if 'VLESS' == proxy_type:
                    entry = VlessProxy.to_entry(proxy_id, private_server)
                elif 'VMess' == proxy_type:
                    entry = VmessProxy.to_entry(proxy_id, private_server)
                else:
                    entry = Hysteria2Proxy.to_entry(proxy_id, private_server)
                helper_proxies.append((proxy_id, entry))
            else:
                raise NotImplementedError('proxy type: %s' % proxy_type)
        except:
            LOGGER.exception('failed to init %s' % private_server)
    init_helper_proxies(config, helper_proxies)


def init_helper_proxies(config, helper_proxies):
    """Start the VLESS/VMess/Hysteria2 sidecar and register its loopback ports."""
    global proxy_helper
    if not helper_proxies:
        if proxy_helper is not None:
            proxy_helper.stop()
            proxy_helper = None
        return
    if proxy_helper is None:
        proxy_helper = ProxyHelper(config)
    ports = proxy_helper.ensure_started([entry for proxy_id, entry in helper_proxies])
    for proxy_id, entry in helper_proxies:
        local_port = ports.get(proxy_id)
        if not local_port:
            LOGGER.error('proxy %s (%s) is not available' % (proxy_id, entry['type']))
            continue
        if 'vless' == entry['type']:
            proxy = VlessProxy(entry['host'], entry['port'], proxy_helper, local_port=local_port)
        elif 'vmess' == entry['type']:
            proxy = VmessProxy(entry['host'], entry['port'], proxy_helper, local_port=local_port)
        else:
            proxy = Hysteria2Proxy(entry['host'], entry['port'], proxy_helper, local_port=local_port)
        proxy.proxy_id = proxy_id
        proxy.node_name = entry.get('name') or ''
        proxies.append(proxy)


def stop_proxy_helper():
    global proxy_helper
    if proxy_helper is not None:
        proxy_helper.stop()
        proxy_helper = None


def decode_chunked(body):
    """Undo Transfer-Encoding: chunked.

    api.ip.sb answers chunked, and shipping the raw framing to json.loads()
    fails with "Extra data: line 2 column 1 (char 5)" -- the parser reads the
    first size line as a number and then chokes on the payload.
    """
    result = []
    while True:
        line_end = body.find(b'\r\n')
        if line_end < 0:
            break
        size_field = body[:line_end].split(b';')[0].strip()
        try:
            size = int(size_field, 16)
        except ValueError:
            break
        body = body[line_end + 2:]
        if size <= 0:
            break
        result.append(body[:size])
        body = body[size + 2:]
    return b''.join(result)


def http_get_once(proxy, scheme, host, port, path, timeout):
    """One GET through one proxy. Returns the decoded body or raises."""
    from ..proxies.helper import socks5_connect
    sock = None
    try:
        sock = networking.create_tcp_socket('127.0.0.1', proxy.local_port, 10)
        sock.settimeout(timeout)
        socks5_connect(sock, host, port)
        if 'https' == scheme:
            sock = tls.wrap_socket(sock, server_hostname=host)
        return http_get_over_socket(sock, host, path)
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def http_get_over_socket(sock, host, path):
    """Send one GET on an established (optionally TLS wrapped) socket.

    Shared by the proxy path and the direct path so chunked decoding and
    status checking cannot drift apart between them.
    """
    request = ('GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n'
               'Connection: close\r\n\r\n') % (path, host, HTTP_GET_USER_AGENT)
    sock.sendall(request.encode('utf-8'))
    chunks = []
    while True:
        chunk = sock.recv(8192)
        if not chunk:
            break
        chunks.append(chunk)
    raw = b''.join(chunks)
    head, _, body = raw.partition(b'\r\n\r\n')
    status = head.split(b'\r\n')[0]
    if b' 200 ' not in status:
        raise ValueError('unexpected status %r' % status)
    headers = {}
    for line in head.split(b'\r\n')[1:]:
        name, _, value = line.partition(b':')
        headers[name.strip().lower()] = value.strip().lower()
    if b'chunked' in headers.get(b'transfer-encoding', b''):
        body = decode_chunked(body)
    return body


def http_get_direct(url, timeout=15):
    """GET a URL without any proxy.

    Subscription URLs are usually reachable directly; only when that fails is
    the proxy path worth its cost, so the caller tries this one first.
    """
    sock = None
    try:
        parsed = urlparse.urlparse(url)
        host = parsed.hostname
        if not host:
            raise ValueError('no host in %r' % url)
        port = parsed.port or (443 if 'https' == parsed.scheme else 80)
        path = parsed.path or '/'
        if parsed.query:
            path += '?' + parsed.query
        sock = networking.create_tcp_socket(host, port, timeout)
        sock.settimeout(timeout)
        if 'https' == parsed.scheme:
            sock = tls.wrap_socket(sock, server_hostname=host)
        return http_get_over_socket(sock, host, path)
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def http_get_via_proxy(url, timeout=25):
    """GET a URL through one of the configured proxies.

    Needed for the exit-IP panel: Android exempts the VPN owner's own process
    from the tunnel, so a plain urlopen() from the manager leaves via the
    carrier and gets blocked. Going through a proxy's loopback SOCKS port puts
    the request back inside the tunnel.

    The candidates are raced concurrently rather than tried one after another.
    Most of the node list is IPv6-only and unreachable from the networks this
    runs on, so a serial walk burns a full timeout per dead node -- measured
    at 40s on device before this changed, against 2.6s once a good node is
    known. Racing costs one wasted handshake for the node that loses.
    """
    parsed = urlparse.urlparse(url)
    host = parsed.hostname
    port = parsed.port or (443 if 'https' == parsed.scheme else 80)
    path = parsed.path or '/'
    if parsed.query:
        path += '?' + parsed.query
    candidates = [proxy for proxy in proxies if getattr(proxy, 'local_port', None) and not proxy.died]
    if not candidates:
        raise IOError('no proxy available')

    # A pinned default server answers this lookup too. The panel exists to show
    # "where do I come out now", so racing by latency would report some other
    # node's address right after the user picked one. Try the pin alone first
    # and fall back to the race only when it is actually broken.
    global last_http_get_proxy_id
    if default_proxy_id:
        for proxy in candidates:
            if getattr(proxy, 'proxy_id', None) == default_proxy_id:
                try:
                    body = http_get_once(proxy, parsed.scheme, host, port, path, timeout)
                    last_http_get_proxy_id = default_proxy_id
                    return body
                except Exception as e:
                    if hasattr(proxy, 'record_latency'):
                        proxy.record_latency(10)
                    LOGGER.info('http_get_via_proxy %s via pinned %s failed: %s' % (url, proxy, e))
                break

    # A proxy nobody has measured yet reports latency 0.0, which sorts *ahead*
    # of every measured one. Prefer measured-and-alive, and put whatever
    # answered last time at the very front so the common case is a single race.
    def rank(proxy):
        sticky = 0 if getattr(proxy, 'proxy_id', None) == last_http_get_proxy_id else 1
        measured = 0 if proxy.latency > 0 else 1
        return sticky, measured, proxy.latency or 9999
    candidates.sort(key=rank)
    candidates = candidates[:HTTP_GET_MAX_CANDIDATES]

    owner = {}
    greenlets = []
    for proxy in candidates:
        greenlet = gevent.spawn(http_get_once, proxy, parsed.scheme, host, port, path, timeout)
        owner[greenlet] = proxy
        greenlets.append(greenlet)

    last_error = None
    winner = None
    try:
        # Return the moment any candidate succeeds: waiting for the rest would
        # make the slowest dead node decide the latency, which is exactly the
        # cost this race is meant to avoid.
        for greenlet in gevent.iwait(greenlets):
            proxy = owner[greenlet]
            if greenlet.exception is not None:
                last_error = greenlet.exception
                if hasattr(proxy, 'record_latency'):
                    proxy.record_latency(10)
                LOGGER.info('http_get_via_proxy %s via %s failed: %s' % (url, proxy, greenlet.exception))
                continue
            if greenlet.value is None:
                continue
            winner = greenlet.value
            last_http_get_proxy_id = getattr(proxy, 'proxy_id', None)
            break
    finally:
        for greenlet in greenlets:
            greenlet.kill(block=False)

    if winner is None:
        raise last_error or IOError('no proxy available')
    return winner


def init_proxies(config):
    global last_refresh_started_at
    last_refresh_started_at = -1
    init_private_proxies(config)
    if tcp_scrambler_enabled:
        TCP_SMUGGLER.try_start_if_network_is_ok()
        TCP_SCRAMBLER.try_start_if_network_is_ok()
    try:
        if not (goagent_public_servers_enabled or ss_public_servers_enabled):
            # No public directory to consult: the user only wants their own
            # servers. Retrying the lookup eight times would only stall
            # startup behind a name that no longer resolves.
            LOGGER.info('public servers disabled, skipping proxy directory')
            # last_refresh_started_at stays -1 on purpose: refresh_proxies()
            # treats that as "directories not loaded yet" and backs off, which
            # is what we want -- the public directory and the https-enforcer
            # blacklist both live on dyn.fqrouter.com and neither resolves.
            # Freshly created proxies already report died=False, so there is
            # nothing to reset here.
            return
        success = False
        for i in range(8):
            if load_public_proxies(config['public_servers']):
                last_refresh_started_at = 0
                if refresh_proxies():
                    success = True
                    break
            retry_interval = math.pow(2, i)
            LOGGER.error('refresh failed, will retry %s seconds later' % retry_interval)
            gevent.sleep(retry_interval)
        if success:
            LOGGER.critical('proxies init successfully')
            us_ip_cache_file = None
            if config['config_file']:
                us_ip_cache_file = os.path.join(os.path.dirname(config['config_file']), 'us_ip')
            us_ip.load_cache(us_ip_cache_file)
            for proxy in proxies:
                if isinstance(proxy, DynamicProxy):
                    proxy = proxy.delegated_to
                if hasattr(proxy, 'proxy_ip'):
                    us_ip.is_us_ip(proxy.proxy_ip)
            us_ip.save_cache(us_ip_cache_file)
        else:
            LOGGER.critical('proxies init failed')
    except:
        LOGGER.exception('failed to init proxies')


def load_public_proxies(public_servers):
    try:
        more_proxies = []
        results = networking.resolve_txt(public_servers['source'])
        for an in results:
            priority, proxy_type, count, partial_dns_record = an.text[0].split(':')[:4]
            count = int(count)
            priority = int(priority)
            if public_servers.get('%s_enabled' % proxy_type, True) and proxy_type in proxy_types:
                for i in range(count):
                    dns_record = '%s.fqrouter.com' % partial_dns_record.replace('#', str(i + 1))
                    dynamic_proxy = DynamicProxy(dns_record=dns_record, type=proxy_type, priority=priority)
                    if dynamic_proxy not in proxies:
                        more_proxies.append(dynamic_proxy)
        LOGGER.info('loaded public servers: %s' % more_proxies)
        proxies.extend(more_proxies)
        return True
    except:
        LOGGER.exception('failed to load proxy from directory')
        return False


def clear_proxy_states():
    global last_refresh_started_at
    last_refresh_started_at = 0
    HTTP_TRY_PROXY.timeout = HTTP_TRY_PROXY.INITIAL_TIMEOUT
    HTTP_TRY_PROXY.slow_ip_list.clear()
    HTTP_TRY_PROXY.host_black_list.clear()
    HTTP_TRY_PROXY.host_slow_list.clear()
    HTTP_TRY_PROXY.host_slow_detection_enabled = True
    TCP_SCRAMBLER.bad_requests.clear()
    # http proxies black list
    HTTP_TRY_PROXY.dst_black_list.clear()
    TCP_SCRAMBLER.dst_black_list.clear()
    GOOGLE_SCRAMBLER.dst_black_list.clear()
    HTTPS_ENFORCER.dst_black_list.clear()
    TCP_SMUGGLER.dst_black_list.clear()
    HTTPS_TRY_PROXY.timeout = HTTPS_TRY_PROXY.INITIAL_TIMEOUT
    HTTPS_TRY_PROXY.slow_ip_list.clear()
    HTTPS_TRY_PROXY.dst_black_list.clear()
    ip_substitution.sub_map.clear()
    for proxy in proxies:
        proxy.clear_latency_records()
        proxy.clear_failed_times()
    GoAgentProxy.global_gray_list = set()
    GoAgentProxy.global_black_list = set()
    GoAgentProxy.google_ip_failed_times = {}
    GoAgentProxy.google_ip_latency_records = {}
    stat.counters = []
    preferred_proxies.clear()
    if tcp_scrambler_enabled:
        TCP_SMUGGLER.try_start_if_network_is_ok()
        TCP_SCRAMBLER.try_start_if_network_is_ok()
    if on_clear_states:
        on_clear_states()