# -*- coding: utf-8 -*-
"""Parse proxy subscriptions into fqrouter private server settings.

A subscription is just a URL that answers with a list of servers. Providers
publish it in one of two shapes:

* Clash/mihomo YAML -- a ``proxies:`` list of dicts with ``type``, ``server``,
  ``port`` and protocol specific keys.
* A list of share links, either as plain text or base64 encoded -- one
  ``vless://``/``hysteria2://``/``ss://``/``trojan://`` URI per line.

Both shapes are normalised here into the flat dicts that
``config_file.add_proxy()`` stores under ``private_servers``, so the rest of
the app never learns where a server came from.

This module only parses; fetching the URL happens in ``pages/upstream.py``
because that is where the proxy pool is available.
"""
import base64
import binascii
import json
import logging

from urllib.parse import unquote, urlparse, parse_qs

LOGGER = logging.getLogger(__name__)

# Share link schemes we understand, mapped to the proxy type name the UI uses.
SCHEME_TO_PROXY_TYPE = {
    'vless': 'VLESS',
    'vmess': 'VMess',
    'hysteria2': 'Hysteria2',
    'hy2': 'Hysteria2',
    'ss': 'Shadowsocks',
}
# Clash types we understand, same mapping.
CLASH_TYPE_TO_PROXY_TYPE = {
    'vless': 'VLESS',
    'vmess': 'VMess',
    'hysteria2': 'Hysteria2',
    'ss': 'Shadowsocks',
    'http': 'HTTP',
}
MAX_SUBSCRIPTION_BYTES = 4 * 1024 * 1024

# Airports pad the node list with pseudo entries that carry account status
# ("remaining traffic: 2036 GB", "expires 2027-06-04") and share the address of
# a real node. They would become duplicate proxies that all dial the same
# server, so they are dropped when a real node covers the same endpoint.
INFO_NAME_KEYWORDS = (
    '剩余流量', '距离下次', '套餐到期', '到期时间', '过期时间', '流量重置',
    '重置剩余', '官网', '客服', '购买', '续费', '订阅地址',
)


def looks_like_info(name):
    """True when a node name reads like an account notice, not a server label."""
    return any(keyword in name for keyword in INFO_NAME_KEYWORDS)


def dedupe(servers):
    """Collapse entries that describe the same endpoint, dropping notices.

    Identity ignores the display name, because airports list one address once
    per entry ("JP-1", "JP-2") to spread load. Those are the same server, so
    keeping both would double the helper ports for no benefit. When an endpoint
    is covered by both a notice and a real label, the real label wins.

    Entries whose name reads like an account notice are dropped outright. They
    point at a fake endpoint (often ``127.0.0.1:1`` or a made-up host), so they
    would otherwise survive deduplication as a node that can never connect and
    would show up in the proxy list as "剩余流量：98.6 GB".
    """
    chosen = {}
    order = []
    for proxy_type, settings in servers:
        if looks_like_info(settings.get('name') or ''):
            continue
        identity = (proxy_type,) + tuple(
            sorted((key, str(value)) for key, value in settings.items() if 'name' != key))
        previous = chosen.get(identity)
        if previous is None:
            chosen[identity] = settings
            order.append(identity)
    return [(identity[0], chosen[identity]) for identity in order]


def parse_subscription(content):
    """Turn a subscription body into a list of private server settings.

    Returns ``(servers, problems)``: ``servers`` holds ``(proxy_type, settings)``
    tuples ready for ``config_file.add_proxy()``; ``problems`` holds one short
    human readable string per skipped entry so the UI can explain what was
    dropped instead of silently returning a shorter list.
    """
    problems = []
    text = decode_body(content)
    if not text.strip():
        return [], ['subscription is empty']

    servers = parse_clash_yaml(text, problems)
    if servers:
        return dedupe(servers), problems
    servers = parse_share_links(text, problems)
    if servers:
        return dedupe(servers), problems

    # Providers sometimes base64 the whole document rather than each link.
    decoded = decode_base64(text)
    if decoded and decoded != text:
        servers = parse_clash_yaml(decoded, problems)
        if servers:
            return dedupe(servers), problems
        servers = parse_share_links(decoded, problems)
        if servers:
            return dedupe(servers), problems

    if not problems:
        problems.append('unrecognised subscription format')
    return [], problems


def decode_body(content):
    """Decode bytes to text, tolerating BOMs and non UTF-8 provider output."""
    if isinstance(content, str):
        return content
    for encoding in ('utf-8-sig', 'utf-8', 'gbk'):
        try:
            return content.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return content.decode('utf-8', 'replace')


def decode_base64(text):
    """Best effort base64 decode, returning '' or the input unchanged on failure.

    Providers emit standard base64, URL-safe base64 and both with or without
    padding, so normalise all four before trying.
    """
    compact = ''.join(text.split())
    if not compact:
        return ''
    candidate = compact
    if any(char in candidate for char in '-_'):
        candidate = candidate.replace('-', '+').replace('_', '/')
    candidate += '=' * (-len(candidate) % 4)
    try:
        return base64.b64decode(candidate).decode('utf-8', 'replace')
    except (binascii.Error, ValueError):
        return ''


def parse_clash_yaml(text, problems):
    """Read the ``proxies:`` list of a Clash/mihomo provider document."""
    try:
        import yaml
    except ImportError:
        return []
    head = text.lstrip()[:1]
    if head not in ('p', 'P', '-', '\ufeff', '#'):
        # Cheap guard: a share link list also starts with letters, but never
        # with "proxies:" and never costs a full document parse to reject.
        if 'proxies:' not in text[:4096]:
            return []
    try:
        document = yaml.safe_load(text)
    except Exception as e:
        # A provider answering with HTML gets reported as a parse problem
        # rather than an exception that would abort the whole import.
        LOGGER.info('subscription is not YAML: %s' % e)
        return []
    if not isinstance(document, dict):
        return []
    entries = document.get('proxies')
    if not isinstance(entries, list):
        return []

    servers = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        clash_type = str(entry.get('type') or '').lower()
        proxy_type = CLASH_TYPE_TO_PROXY_TYPE.get(clash_type)
        name = str(entry.get('name') or '')
        if not proxy_type:
            problems.append('%s: unsupported type %s' % (name or '?', clash_type or '?'))
            continue
        try:
            if 'VLESS' == proxy_type:
                servers.append((proxy_type, clash_vless(entry, name)))
            elif 'VMess' == proxy_type:
                servers.append((proxy_type, clash_vmess(entry, name)))
            elif 'Hysteria2' == proxy_type:
                servers.append((proxy_type, clash_hysteria2(entry, name)))
            elif 'HTTP' == proxy_type:
                servers.append((proxy_type, clash_http(entry, name)))
            else:
                servers.append((proxy_type, clash_shadowsocks(entry, name)))
        except (KeyError, TypeError, ValueError) as e:
            problems.append('%s: %s' % (name or '?', e))
    return servers


def clash_vless(entry, name):
    """Map a Clash ``type: vless`` entry onto our VLESS settings."""
    reality = entry.get('reality-opts') or {}
    ws = entry.get('ws-opts') or {}
    grpc = entry.get('grpc-opts') or {}
    headers = ws.get('headers') or {}
    network = str(entry.get('network') or 'tcp').lower()
    security = 'none'
    if entry.get('reality-opts'):
        security = 'reality'
    elif entry.get('tls'):
        security = 'tls'
    settings = {
        'name': name,
        'host': str(entry['server']),
        'port': int(entry['port']),
        'uuid': str(entry.get('uuid') or ''),
        'flow': str(entry.get('flow') or ''),
        'network': network,
        'security': security,
        'sni': str(entry.get('servername') or entry.get('sni') or ''),
        'alpn': ','.join(as_list(entry.get('alpn'))),
        'fingerprint': str(entry.get('client-fingerprint') or ''),
        'public_key': str(reality.get('public-key') or ''),
        'short_id': str(reality.get('short-id') or ''),
        'spider_x': str(reality.get('spider-x') or ''),
        'ws_path': str(ws.get('path') or ''),
        'ws_host': str(headers.get('Host') or ''),
        'grpc_service': str(grpc.get('grpc-service-name') or ''),
        'xhttp_path': str((entry.get('xhttp-opts') or {}).get('path') or ''),
        'xhttp_mode': str((entry.get('xhttp-opts') or {}).get('mode') or ''),
        'insecure': 'true' if entry.get('skip-cert-verify') else '',
    }
    if not settings['uuid']:
        raise ValueError('missing uuid')
    return settings


def clash_vmess(entry, name):
    """Map a Clash ``type: vmess`` entry onto our VMess settings."""
    ws = entry.get('ws-opts') or {}
    grpc = entry.get('grpc-opts') or {}
    headers = ws.get('headers') or {}
    network = str(entry.get('network') or 'tcp').lower()
    settings = {
        'name': name,
        'host': str(entry['server']),
        'port': int(entry['port']),
        'uuid': str(entry.get('uuid') or ''),
        'cipher': str(entry.get('cipher') or 'auto'),
        'network': network,
        'security': 'tls' if entry.get('tls') else 'none',
        'sni': str(entry.get('servername') or entry.get('sni') or ''),
        'alpn': ','.join(as_list(entry.get('alpn'))),
        'fingerprint': str(entry.get('client-fingerprint') or ''),
        'ws_path': str(ws.get('path') or ''),
        'ws_host': str(headers.get('Host') or ''),
        'grpc_service': str(grpc.get('grpc-service-name') or ''),
        'insecure': 'true' if entry.get('skip-cert-verify') else '',
    }
    if not settings['uuid']:
        raise ValueError('missing uuid')
    return settings


def clash_hysteria2(entry, name):
    """Map a Clash ``type: hysteria2`` entry onto our Hysteria2 settings."""
    return {
        'name': name,
        'host': str(entry['server']),
        'port': int(entry['port']),
        'password': str(entry.get('password') or entry.get('auth') or ''),
        'sni': str(entry.get('sni') or entry.get('servername') or ''),
        'alpn': ','.join(as_list(entry.get('alpn'))),
        'fingerprint': str(entry.get('client-fingerprint') or ''),
        'insecure': 'true' if entry.get('skip-cert-verify') else '',
        'obfs': str(entry.get('obfs') or ''),
        'obfs_password': str(entry.get('obfs-password') or ''),
        'up': str(entry.get('up') or ''),
        'down': str(entry.get('down') or ''),
        'congestion': '',
        'udp_idle_timeout': '',
    }


def clash_shadowsocks(entry, name):
    """Map a Clash ``type: ss`` entry onto our Shadowsocks settings."""
    return {
        'name': name,
        'host': str(entry['server']),
        'port': int(entry['port']),
        'password': str(entry.get('password') or ''),
        'encrypt_method': str(entry.get('cipher') or ''),
    }


def clash_http(entry, name):
    """Map a Clash ``type: http`` entry onto our HTTP proxy settings.

    ``traffic_type`` covers both the relay (plain HTTP) and the CONNECT
    (HTTPS) variants; proxy_client.py instantiates one of each.
    """
    return {
        'name': name,
        'host': str(entry['server']),
        'port': int(entry['port']),
        'username': str(entry.get('username') or ''),
        'password': str(entry.get('password') or ''),
        'traffic_type': 'HTTP/HTTPS',
        'transport_type': 'SSL' if entry.get('tls') else 'HTTP',
    }


def parse_share_links(text, problems):
    """Read one share link per line, skipping blank lines and comments."""
    servers = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if '://' not in line:
            continue
        try:
            parsed = parse_share_link(line)
        except ValueError as e:
            problems.append('%s: %s' % (shorten(line), e))
            continue
        if parsed is None:
            problems.append('%s: unsupported scheme' % shorten(line))
            continue
        servers.append(parsed)
    return servers


def shorten(link, limit=40):
    """Trim a share link for use inside an error message."""
    return link if len(link) <= limit else link[:limit] + '...'


def parse_vmess_link(link):
    """Parse the two VMess share link shapes that airports actually publish.

    The classic shape carries a base64 encoded JSON blob::

        vmess://eyJ2IjoiMiIsInBzIjoiSEtHIiwiYWRkIjoiaC5leGFtcGxlLmNvbSIsLi4ufQ==

    v2rayN also emits a URI shaped one that reuses the query string style of
    VLESS::

        vmess://uuid@host:443?type=ws&security=tls&path=/ray#name
    """
    body = link[len('vmess://'):]
    if '@' in body.split('#', 1)[0].split('?', 1)[0]:
        return parse_vmess_uri(link)
    decoded = decode_base64(unquote(body.split('#', 1)[0]))
    if not decoded:
        raise ValueError('missing vmess payload')
    try:
        document = json.loads(decoded)
    except ValueError:
        raise ValueError('vmess payload is not json')
    if not isinstance(document, dict):
        raise ValueError('vmess payload is not an object')

    def field(*keys):
        for key in keys:
            value = document.get(key)
            if value not in (None, ''):
                return str(value)
        return ''

    host = field('add', 'address')
    port = field('port')
    if not host or not port:
        raise ValueError('missing host or port')
    tls = field('tls').lower()
    network = field('net', 'network').lower() or 'tcp'
    ws_path = field('path')
    ws_host = field('host')
    settings = {
        'name': field('ps', 'remarks', 'name'),
        'host': host,
        'port': int(port),
        'uuid': field('id', 'uuid'),
        'cipher': field('scy', 'security') or 'auto',
        'network': network,
        'security': 'tls' if tls in ('tls', 'reality') else 'none',
        'sni': field('sni', 'peer'),
        'alpn': field('alpn'),
        'fingerprint': field('fp'),
        'ws_path': ws_path if network in ('ws', 'h2') else '',
        'ws_host': ws_host if network in ('ws', 'h2') else '',
        'grpc_service': ws_path if network == 'grpc' else '',
        'insecure': 'true' if field('allowinsecure', 'allowInsecure') in ('1', 'true') else '',
    }
    if not settings['uuid']:
        raise ValueError('missing uuid')
    return 'VMess', settings


def parse_vmess_uri(link):
    """Parse ``vmess://uuid@host:port?query#name`` (v2rayN style)."""
    parsed = urlparse(link)
    query = parse_qs(parsed.query)

    def first(key, default=''):
        values = query.get(key)
        return values[0] if values else default

    if parsed.hostname is None or parsed.port is None:
        raise ValueError('missing host or port')
    network = first('type', 'tcp')
    security = first('security', 'none')
    settings = {
        'name': unquote(parsed.fragment or ''),
        'host': parsed.hostname,
        'port': parsed.port,
        'uuid': unquote(parsed.username or ''),
        'cipher': first('encryption', 'auto'),
        'network': network,
        'security': security,
        'sni': first('sni'),
        'alpn': first('alpn'),
        'fingerprint': first('fp'),
        'ws_path': first('path'),
        'ws_host': first('host'),
        'grpc_service': first('serviceName'),
        'insecure': 'true' if first('allowInsecure') in ('1', 'true') else '',
    }
    if not settings['uuid']:
        raise ValueError('missing uuid')
    return 'VMess', settings


def parse_share_link(link):
    """Parse a single ``scheme://userinfo@host:port?query#name`` link."""
    if link.lower().startswith('vmess://'):
        return parse_vmess_link(link)
    parsed = urlparse(link)
    proxy_type = SCHEME_TO_PROXY_TYPE.get(parsed.scheme.lower())
    if not proxy_type:
        return None
    query = parse_qs(parsed.query)

    def first(key, default=''):
        values = query.get(key)
        return values[0] if values else default

    if parsed.hostname is None or parsed.port is None:
        raise ValueError('missing host or port')
    name = unquote(parsed.fragment or '')

    if 'VLESS' == proxy_type:
        settings = {
            'name': name,
            'host': parsed.hostname,
            'port': parsed.port,
            'uuid': unquote(parsed.username or ''),
            'flow': first('flow'),
            'network': first('type', 'tcp'),
            'security': first('security', 'none'),
            'sni': first('sni'),
            'alpn': first('alpn'),
            'fingerprint': first('fp'),
            'public_key': first('pbk'),
            'short_id': first('sid'),
            'spider_x': first('spx'),
            'ws_path': first('path'),
            'ws_host': first('host'),
            'grpc_service': first('serviceName'),
            'xhttp_path': first('path') if 'xhttp' == first('type') else '',
            'xhttp_mode': first('mode'),
            'insecure': 'true' if first('allowInsecure') in ('1', 'true') else '',
        }
        if not settings['uuid']:
            raise ValueError('missing uuid')
        return proxy_type, settings

    if 'Hysteria2' == proxy_type:
        return proxy_type, {
            'name': name,
            'host': parsed.hostname,
            'port': parsed.port,
            'password': unquote(parsed.username or '') or first('auth'),
            'sni': first('sni'),
            'alpn': first('alpn'),
            'fingerprint': first('fp'),
            'insecure': 'true' if first('insecure') in ('1', 'true') else '',
            'obfs': first('obfs'),
            'obfs_password': first('obfs-password'),
            'up': first('up'),
            'down': first('down'),
            'congestion': '',
            'udp_idle_timeout': '',
        }

    # Shadowsocks: credentials are either userinfo (method:password) or the
    # whole userinfo is base64 of "method:password".
    userinfo = unquote(parsed.username or '')
    password = unquote(parsed.password or '')
    if not password:
        decoded = decode_base64(userinfo)
        if ':' in decoded:
            userinfo, password = decoded.split(':', 1)
    if not userinfo or not password:
        raise ValueError('missing cipher or password')
    return proxy_type, {
        'name': name,
        'host': parsed.hostname,
        'port': parsed.port,
        'password': password,
        'encrypt_method': userinfo,
    }


def as_list(value):
    """Normalise a YAML scalar-or-list field into a list of strings."""
    if not value:
        return []
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value]
    return [str(value)]
