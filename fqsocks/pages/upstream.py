# -*- coding: utf-8 -*-
import http.client as httplib
import time
import logging
import os.path
import json
from datetime import datetime
from uuid import uuid4

import gevent
import jinja2

from .. import stat
from .. import httpd
from ..gateways import proxy_client
from ..proxies.http_try import HTTP_TRY_PROXY
from .. import config_file
from .. import networking
from .. import subscription


PROXIES_HTML_FILE = os.path.join(os.path.dirname(__file__), '..', 'templates', 'proxies.html')
UPSTREAM_HTML_FILE = os.path.join(os.path.dirname(__file__), '..', 'templates', 'upstream.html')
LOGGER = logging.getLogger(__name__)
MAX_TIME_RANGE = 60 * 10
SUBSCRIPTION_TIMEOUT = 20


@httpd.http_handler('POST', 'refresh-proxies')
def handle_refresh_proxies(environ, start_response):
    start_response(httplib.OK, [('Content-Type', 'text/plain')])
    proxy_client.auto_fix_enabled = True
    proxy_client.clear_proxy_states()
    proxy_client.refresh_proxies()
    return ['OK']


@httpd.http_handler('GET', 'proxies')
def handle_list_proxies(environ, start_response):
    start_response(httplib.OK, [('Content-Type', 'text/html')])
    default_proxy_id = config_file.read_config().get('default_proxy_id')
    proxies_counters = {}
    for counter in stat.counters:
        proxies_counters.setdefault(counter.proxy.public_name, []).append(counter)
    after = time.time() - MAX_TIME_RANGE
    proxies_stats = {}
    # py3 cannot sort None against str; public_name is None until a proxy has
    # been used, so sort on an empty string instead
    for proxy_public_name, proxy_counters in sorted(proxies_counters.items(),
                                                    key=lambda item: item[0] or ''):
        rx_bytes_list, rx_seconds_list, _ = zip(*[counter.total_rx(after) for counter in proxy_counters])
        rx_bytes = sum(rx_bytes_list)
        rx_seconds = sum(rx_seconds_list)
        if rx_seconds:
            rx_speed = rx_bytes / (rx_seconds * 1000)
        else:
            rx_speed = 0
        tx_bytes_list, tx_seconds_list, _ = zip(*[counter.total_tx(after) for counter in proxy_counters])
        tx_bytes = sum(tx_bytes_list)
        tx_seconds = sum(tx_seconds_list)
        if tx_seconds:
            tx_speed = tx_bytes / (tx_seconds * 1000)
        else:
            tx_speed = 0
        if not proxy_public_name:
            continue
        proxies_stats[proxy_public_name] = {
            'proxy_id': None,
            'rx_speed_value': rx_speed,
            'rx_speed_label': '%05.2f KB/s' % rx_speed,
            'rx_bytes_value': rx_bytes,
            'rx_bytes_label': to_human_readable_size(rx_bytes),
            'tx_speed_value': tx_speed,
            'tx_speed_label': '%05.2f KB/s' % tx_speed,
            'tx_bytes_value': tx_bytes,
            'tx_bytes_label': to_human_readable_size(tx_bytes)
        }
    for proxy in proxy_client.proxies:
        proxy_public_name = proxy.public_name
        if not proxy_public_name:
            continue
        if proxy_public_name in proxies_stats:
            row = proxies_stats[proxy_public_name]
            row['died'] = row.get('died', False) or proxy.died
            # Two subscriptions can carry the same node name. The row is keyed
            # by name, so keep whichever id is pinned instead of letting the
            # last proxy win -- otherwise the star looks unset for the very
            # node the user pinned.
            if not row.get('proxy_id') or proxy.proxy_id == default_proxy_id:
                row['proxy_id'] = proxy.proxy_id
        else:
            proxies_stats[proxy_public_name] = {
                'proxy_id': proxy.proxy_id,
                'died': proxy.died,
                'rx_speed_value': 0,
                'rx_speed_label': '00.00 KB/s',
                'rx_bytes_value': 0,
                'rx_bytes_label': '000.00 B',
                'tx_speed_value': 0,
                'tx_speed_label': '00.00 KB/s',
                'tx_bytes_value': 0,
                'tx_bytes_label': '000.00 B'
            }
    with open(PROXIES_HTML_FILE) as f:
        template = jinja2.Template(f.read())
    return [template.render(proxies_stats=order_proxies_stats(proxies_stats, default_proxy_id),
                            default_proxy_id=default_proxy_id,
                            _=environ['select_text']).encode('utf8')]


def order_proxies_stats(proxies_stats, default_proxy_id):
    """Put the pinned default first, keep the rest in name order.

    The table is rendered from this dict, and dicts keep insertion order, so
    re-inserting is enough -- no template sorting needed.
    """
    ordered = {}
    if default_proxy_id:
        for name, stats in proxies_stats.items():
            if stats.get('proxy_id') == default_proxy_id:
                ordered[name] = stats
    for name, stats in proxies_stats.items():
        if name not in ordered:
            ordered[name] = stats
    return ordered


def enable_proxies():
    proxy_client.clear_proxy_states()
    gevent.spawn(proxy_client.init_proxies, config_file.read_config())


def disable_proxies():
    proxy_client.proxies = []
    proxy_client.stop_proxy_helper()
    proxy_client.clear_proxy_states()


@httpd.http_handler('POST', 'tcp-scrambler/enable')
def handle_enable_tcp_scrambler(environ, start_response):
    proxy_client.tcp_scrambler_enabled = True
    config_file.update_config(tcp_scrambler_enabled=True)
    start_response(httplib.OK, [('Content-Type', 'text/plain')])
    return []


@httpd.http_handler('POST', 'tcp-scrambler/disable')
def handle_disable_tcp_scrambler(environ, start_response):
    proxy_client.tcp_scrambler_enabled = False
    config_file.update_config(tcp_scrambler_enabled=False)
    start_response(httplib.OK, [('Content-Type', 'text/plain')])
    return []


@httpd.http_handler('POST', 'google-scrambler/enable')
def handle_enable_googlescrambler(environ, start_response):
    proxy_client.google_scrambler_enabled = True
    config_file.update_config(google_scrambler_enabled=True)
    start_response(httplib.OK, [('Content-Type', 'text/plain')])
    return []


@httpd.http_handler('POST', 'google-scrambler/disable')
def handle_disable_google_scrambler(environ, start_response):
    proxy_client.google_scrambler_enabled = False
    config_file.update_config(google_scrambler_enabled=False)
    start_response(httplib.OK, [('Content-Type', 'text/plain')])
    return []


@httpd.http_handler('POST', 'https-enforcer/enable')
def handle_enable_https_enforcer(environ, start_response):
    proxy_client.https_enforcer_enabled = True
    config_file.update_config(https_enforcer_enabled=True)
    start_response(httplib.OK, [('Content-Type', 'text/plain')])
    return []


@httpd.http_handler('POST', 'https-enforcer/disable')
def handle_disable_https_enforcer(environ, start_response):
    proxy_client.https_enforcer_enabled = False
    config_file.update_config(https_enforcer_enabled=False)
    start_response(httplib.OK, [('Content-Type', 'text/plain')])
    return []


@httpd.http_handler('POST', 'china-shortcut/enable')
def handle_enable_china_shortcut(environ, start_response):
    proxy_client.china_shortcut_enabled = True
    config_file.update_config(china_shortcut_enabled=True)
    start_response(httplib.OK, [('Content-Type', 'text/plain')])
    return []


@httpd.http_handler('POST', 'china-shortcut/disable')
def handle_disable_china_shortcut(environ, start_response):
    proxy_client.china_shortcut_enabled = False
    config_file.update_config(china_shortcut_enabled=False)
    start_response(httplib.OK, [('Content-Type', 'text/plain')])
    return []


@httpd.http_handler('POST', 'direct-access/enable')
def handle_enable_direct_access(environ, start_response):
    proxy_client.direct_access_enabled = True
    config_file.update_config(direct_access_enabled=True)
    start_response(httplib.OK, [('Content-Type', 'text/plain')])
    return []


@httpd.http_handler('POST', 'direct-access/disable')
def handle_disable_direct_access(environ, start_response):
    proxy_client.direct_access_enabled = False
    config_file.update_config(direct_access_enabled=False)
    start_response(httplib.OK, [('Content-Type', 'text/plain')])
    return []


@httpd.http_handler('POST', 'hosted-domain/enable')
def handle_enable_hosted_domain(environ, start_response):
    networking.DNS_HANDLER.enable_hosted_domain = True
    config_file.update_config(hosted_domain_enabled=True)
    start_response(httplib.OK, [('Content-Type', 'text/plain')])
    return []


@httpd.http_handler('POST', 'hosted-domain/disable')
def handle_disable_hosted_domain(environ, start_response):
    networking.DNS_HANDLER.enable_hosted_domain = False
    config_file.update_config(hosted_domain_enabled=False)
    start_response(httplib.OK, [('Content-Type', 'text/plain')])
    return []


@httpd.http_handler('POST', 'prefers-private-proxy/enable')
def handle_enable_prefers_private_proxy(environ, start_response):
    proxy_client.prefers_private_proxy = True
    config_file.update_config(prefers_private_proxy=True)
    start_response(httplib.OK, [('Content-Type', 'text/plain')])
    return []


@httpd.http_handler('POST', 'prefers-private-proxy/disable')
def handle_disable_prefers_private_proxy(environ, start_response):
    proxy_client.prefers_private_proxy = False
    config_file.update_config(prefers_private_proxy=False)
    start_response(httplib.OK, [('Content-Type', 'text/plain')])
    return []


@httpd.http_handler('POST', 'goagent-public-servers/enable')
def handle_enable_goagent_public_servers(environ, start_response):
    def apply(config):
        config['public_servers']['goagent_enabled'] = True

    proxy_client.goagent_public_servers_enabled = True
    config_file.update_config(apply)
    disable_proxies()
    enable_proxies()
    start_response(httplib.OK, [('Content-Type', 'text/plain')])
    return []


@httpd.http_handler('POST', 'goagent-public-servers/disable')
def handle_disable_goagent_public_servers(environ, start_response):
    def apply(config):
        config['public_servers']['goagent_enabled'] = False

    proxy_client.goagent_public_servers_enabled = False
    config_file.update_config(apply)
    disable_proxies()
    enable_proxies()
    start_response(httplib.OK, [('Content-Type', 'text/plain')])
    return []


@httpd.http_handler('POST', 'ss-public-servers/enable')
def handle_enable_ss_public_servers(environ, start_response):
    def apply(config):
        config['public_servers']['ss_enabled'] = True

    proxy_client.ss_public_servers_enabled = True
    config_file.update_config(apply)
    disable_proxies()
    enable_proxies()
    start_response(httplib.OK, [('Content-Type', 'text/plain')])
    return []


@httpd.http_handler('POST', 'ss-public-servers/disable')
def handle_disable_ss_public_servers(environ, start_response):
    def apply(config):
        config['public_servers']['ss_enabled'] = False

    proxy_client.ss_public_servers_enabled = False
    config_file.update_config(apply)
    disable_proxies()
    enable_proxies()
    start_response(httplib.OK, [('Content-Type', 'text/plain')])
    return []


@httpd.http_handler('POST', 'proxies/add')
def handle_add_proxy(environ, start_response):
    start_response(httplib.OK, [('Content-Type', 'text/plain')])
    private_server = to_private_server(environ)
    if isinstance(private_server, str):
        return [private_server]
    proxy_type = environ['REQUEST_ARGUMENTS']['proxy_type'].value

    def apply(config):
        config_file.add_proxy(config, proxy_type=proxy_type,**private_server)

    config_file.update_config(apply)
    disable_proxies()
    enable_proxies()
    return []


@httpd.http_handler('POST', 'subscriptions/add')
def handle_add_subscription(environ, start_response):
    """Import every server of a subscription URL.

    Answers plain text: an empty body means success, anything else is the
    error to show in the dialog. Imported servers are recorded with their
    subscription so a later refresh replaces them instead of piling up
    duplicates next to stale ones.
    """
    start_response(httplib.OK, [('Content-Type', 'text/plain; charset=utf-8')])
    _ = environ['select_text']
    url = (environ['REQUEST_ARGUMENTS']['url'].value or '').strip()
    if not url:
        return [_('Subscription URL must not be empty', '订阅地址必填')]
    if not url.startswith('http://') and not url.startswith('https://'):
        return [_('Subscription URL must start with http:// or https://',
                  '订阅地址必须以 http:// 或 https:// 开头')]

    try:
        body = fetch_subscription(url)
    except Exception as e:
        LOGGER.exception('failed to fetch subscription %s' % url)
        return [_('Failed to download: %s', '下载失败：%s') % e]

    servers, problems = subscription.parse_subscription(body)
    if not servers:
        detail = problems[0] if problems else _('no server found', '没有找到节点')
        return [_('No server could be imported: %s', '没有可导入的节点：%s') % detail]

    proxy_ids = []
    new_servers = {}
    subscription_id = str(uuid4())
    for proxy_type, settings in servers:
        proxy_id = str(uuid4())
        proxy_ids.append(proxy_id)
        settings = dict(settings)
        settings['proxy_type'] = proxy_type
        settings['subscription_id'] = subscription_id
        new_servers[proxy_id] = settings

    def apply(config):
        config['private_servers'].update(new_servers)
        config.setdefault('subscriptions', {})[subscription_id] = {
            'url': url,
            'proxy_ids': proxy_ids,
            'imported_at': int(time.time()),
        }

    config_file.update_config(apply)
    disable_proxies()
    enable_proxies()
    LOGGER.info('imported %d server(s) from %s (%d skipped)'
                % (len(servers), url, len(problems)))
    return []


@httpd.http_handler('POST', 'subscriptions/refresh')
def handle_refresh_subscription(environ, start_response):
    """Re-download every subscription and swap in its current server list."""
    start_response(httplib.OK, [('Content-Type', 'text/plain; charset=utf-8')])
    _ = environ['select_text']
    config = config_file.read_config()
    subscriptions = config.get('subscriptions') or {}
    if not subscriptions:
        return [_('No subscription to refresh', '没有可刷新的订阅')]

    errors = []
    imported = 0
    for subscription_id, record in subscriptions.items():
        url = record.get('url')
        if not url:
            continue
        try:
            body = fetch_subscription(url)
            servers, problems = subscription.parse_subscription(body)
            if not servers:
                raise ValueError(problems[0] if problems else 'no server found')
        except Exception as e:
            LOGGER.exception('failed to refresh subscription %s' % url)
            errors.append('%s: %s' % (url, e))
            continue
        imported += replace_subscription(subscription_id, servers)
    disable_proxies()
    enable_proxies()
    if errors:
        return [_('Some subscriptions failed:\n%s', '部分订阅刷新失败：\n%s') % '\n'.join(errors)]
    LOGGER.info('refreshed %d server(s) from %d subscription(s)'
                % (imported, len(subscriptions)))
    return []


def fetch_subscription(url):
    """Download a subscription, preferring a direct connection.

    The app process is exempt from its own tunnel, so a direct GET normally
    works and avoids waiting for a proxy to warm up. Only if that fails is the
    proxy path tried -- it is the only way out when the provider sits behind
    the same block this app exists to bypass.
    """
    try:
        return proxy_client.http_get_direct(url, timeout=SUBSCRIPTION_TIMEOUT)
    except Exception as e:
        LOGGER.info('direct fetch of %s failed: %s' % (url, e))
    return proxy_client.http_get_via_proxy(url, timeout=SUBSCRIPTION_TIMEOUT)


def _add_private_server(proxy_id, settings):
    def apply(config):
        config['private_servers'][proxy_id] = settings
    config_file.update_config(apply)


def replace_subscription(subscription_id, servers):
    """Swap one subscription's servers for a freshly downloaded list.

    Old ids are dropped before the new ones are added so a refresh never
    leaves orphans behind; the remaining subscriptions are untouched.
    """
    new_ids = []
    new_servers = {}
    for proxy_type, settings in servers:
        proxy_id = str(uuid4())
        new_ids.append(proxy_id)
        settings = dict(settings)
        settings['proxy_type'] = proxy_type
        settings['subscription_id'] = subscription_id
        new_servers[proxy_id] = settings

    def apply(config):
        record = config.setdefault('subscriptions', {}).get(subscription_id) or {}
        for old_id in record.get('proxy_ids') or []:
            config['private_servers'].pop(old_id, None)
        config['private_servers'].update(new_servers)
        record['proxy_ids'] = new_ids
        record['imported_at'] = int(time.time())
        config['subscriptions'][subscription_id] = record

    config_file.update_config(apply)
    return len(new_servers)


@httpd.http_handler('POST', 'subscriptions/delete')
def handle_delete_subscription(environ, start_response):
    """Remove a subscription together with every server it created."""
    start_response(httplib.OK, [('Content-Type', 'text/plain; charset=utf-8')])
    subscription_id = environ['REQUEST_ARGUMENTS']['subscription_id'].value

    def apply(config):
        record = (config.get('subscriptions') or {}).pop(subscription_id, None) or {}
        for proxy_id in record.get('proxy_ids') or []:
            config['private_servers'].pop(proxy_id, None)

    config_file.update_config(apply)
    disable_proxies()
    enable_proxies()
    return []


@httpd.http_handler('GET', 'subscriptions')
def handle_list_subscriptions(environ, start_response):
    """List imported subscriptions for the management dialog."""
    start_response(httplib.OK, [('Content-Type', 'application/json; charset=utf-8')])
    subscriptions = config_file.read_config().get('subscriptions') or {}
    items = []
    for subscription_id, record in subscriptions.items():
        items.append({
            'subscription_id': subscription_id,
            'url': record.get('url') or '',
            'count': len(record.get('proxy_ids') or []),
            'imported_at': record.get('imported_at') or 0,
        })
    items.sort(key=lambda item: item['imported_at'])
    yield json.dumps(items)


@httpd.http_handler('POST', 'proxies/update')
def handle_update_proxy(environ, start_response):
    start_response(httplib.OK, [('Content-Type', 'text/plain')])
    proxy_id = environ['REQUEST_ARGUMENTS']['proxy_id'].value
    proxy_type = environ['REQUEST_ARGUMENTS']['proxy_type'].value
    private_server = to_private_server(environ)
    if isinstance(private_server, str):
        return [private_server]
    private_server['proxy_type'] = proxy_type
    def apply(config):
        config['private_servers'][proxy_id] = private_server

    config_file.update_config(apply)
    disable_proxies()
    enable_proxies()
    return []


def to_private_server(environ):
    _ = environ['select_text']
    args = {key: environ['REQUEST_ARGUMENTS'][key].value for key in environ['REQUEST_ARGUMENTS'].keys()}
    args.pop('proxy_id', None)
    proxy_type = args['proxy_type']
    if 'GoAgent' == proxy_type:
        appid = args['appid']
        if not appid:
            return _('App Id must not be empty', 'App Id 必填')
        return {
            'appid': appid,
            'path': args.get('path') or '/2',
            'goagent_version': args.get('goagent_version') or 'auto',
            'goagent_options': args.get('goagent_options'),
            'goagent_password': args.get('goagent_password')
        }
    elif 'SSH' == proxy_type:
        host = args['host']
        if not host:
            return _('Host must not be empty', '主机必填')
        port = args['port']
        if not port:
            return _('Port must not be empty', '端口必填')
        try:
            port = int(port)
        except:
            return _('Port must be number', '端口必须是数字')
        username = args['username']
        if not username:
            return _('User name must not be empty', '用户名必填')
        password = args.get('password')
        connections_count = int(args.get('connections_count') or 4)
        return {
            'host': host,
            'port': port,
            'username': username,
            'password': password,
            'connections_count': connections_count
        }
    elif 'Shadowsocks' == proxy_type:
        host = args['host']
        if not host:
            return _('Host must not be empty', '主机必填')
        port = args['port']
        if not port:
            return _('Port must not be empty', '端口必填')
        password = args.get('password')
        if not password:
            return _('Password must not be empty', '密码必填')
        encrypt_method = args.get('encrypt_method')
        if not encrypt_method:
            return _('Encrypt method must not be empty', '加密方式必填')
        return {
            'host': host,
            'port': port,
            'password': password,
            'encrypt_method': encrypt_method
        }
    elif 'HTTP' == proxy_type:
        host = args['host']
        if not host:
            return _('Host must not be empty', '主机必填')
        port = args['port']
        if not port:
            return _('Port must not be empty', '端口必填')
        try:
            port = int(port)
        except:
            return _('Port must be number', '端口必须是数字')
        username = args['username']
        password = args.get('password')
        return {
            'host': host,
            'port': port,
            'username': username,
            'password': password,
            'traffic_type': args.get('traffic_type') or 'HTTP/HTTPS',
            'transport_type': args.get('transport_type') or 'HTTP'
        }
    elif 'SPDY' == proxy_type:
        host = args['host']
        if not host:
            return _('Host must not be empty', '主机必填')
        port = args['port']
        if not port:
            return _('Port must not be empty', '端口必填')
        try:
            port = int(port)
        except:
            return _('Port must be number', '端口必须是数字')
        username = args['username']
        if not username:
            return _('User name must not be empty', '用户名必填')
        password = args.get('password')
        if not password:
            return _('Password must not be empty', '密码必填')
        connections_count = int(args.get('connections_count') or 4)
        return {
            'host': host,
            'port': port,
            'username': username,
            'password': password,
            'traffic_type': args.get('traffic_type') or 'HTTP/HTTPS',
            'connections_count': connections_count
        }
    elif 'VLESS' == proxy_type:
        host = args['host']
        if not host:
            return _('Host must not be empty', '主机必填')
        port = args['port']
        if not port:
            return _('Port must not be empty', '端口必填')
        try:
            port = int(port)
        except:
            return _('Port must be number', '端口必须是数字')
        uuid = args.get('uuid')
        if not uuid:
            return _('User ID must not be empty', '用户 ID 必填')
        security = args.get('security') or 'none'
        if 'reality' == security:
            if not args.get('public_key'):
                return _('Public key must not be empty', '公钥必填')
            if not args.get('sni'):
                return _('Server name must not be empty', '服务器名称必填')
        return {
            'host': host,
            'port': port,
            'uuid': uuid,
            'flow': args.get('flow'),
            'network': args.get('network') or 'tcp',
            'security': security,
            'sni': args.get('sni'),
            'alpn': args.get('alpn'),
            'fingerprint': args.get('fingerprint'),
            'public_key': args.get('public_key'),
            'short_id': args.get('short_id'),
            'spider_x': args.get('spider_x'),
            'ws_path': args.get('ws_path'),
            'ws_host': args.get('ws_host'),
            'grpc_service': args.get('grpc_service'),
            'xhttp_path': args.get('xhttp_path'),
            'xhttp_mode': args.get('xhttp_mode'),
            'pin_sha256': args.get('pin_sha256'),
            'insecure': args.get('insecure')
        }
    elif 'VMess' == proxy_type:
        host = args['host']
        if not host:
            return _('Host must not be empty', '主机必填')
        port = args['port']
        if not port:
            return _('Port must not be empty', '端口必填')
        try:
            port = int(port)
        except:
            return _('Port must be number', '端口必须是数字')
        uuid = args.get('uuid')
        if not uuid:
            return _('User ID must not be empty', '用户 ID 必填')
        return {
            'host': host,
            'port': port,
            'uuid': uuid,
            'cipher': args.get('cipher') or 'auto',
            'network': args.get('network') or 'tcp',
            'security': args.get('security') or 'none',
            'sni': args.get('sni'),
            'alpn': args.get('alpn'),
            'fingerprint': args.get('fingerprint'),
            'ws_path': args.get('ws_path'),
            'ws_host': args.get('ws_host'),
            'grpc_service': args.get('grpc_service'),
            'pin_sha256': args.get('pin_sha256'),
            'insecure': args.get('insecure')
        }
    elif 'Hysteria2' == proxy_type:
        host = args['host']
        if not host:
            return _('Host must not be empty', '主机必填')
        port = args['port']
        if not port:
            return _('Port must not be empty', '端口必填')
        try:
            port = int(port)
        except:
            return _('Port must be number', '端口必须是数字')
        obfs = args.get('obfs')
        if obfs and not args.get('obfs_password'):
            return _('Obfs password must not be empty', '混淆密码必填')
        return {
            'host': host,
            'port': port,
            'password': args.get('password'),
            'sni': args.get('sni'),
            'alpn': args.get('alpn'),
            'fingerprint': args.get('fingerprint'),
            'pin_sha256': args.get('pin_sha256'),
            'insecure': args.get('insecure'),
            'obfs': obfs,
            'obfs_password': args.get('obfs_password'),
            'up': args.get('up'),
            'down': args.get('down'),
            'congestion': args.get('congestion'),
            'udp_idle_timeout': args.get('udp_idle_timeout')
        }
    else:
        return _('Internal Error', '内部错误')


@httpd.http_handler('GET', 'proxy')
def handle_get_proxy(environ, start_response):
    proxy_id = environ['REQUEST_ARGUMENTS']['proxy_id'].value
    proxy = config_file.read_config()['private_servers'].get(proxy_id)
    start_response(httplib.OK, [('Content-Type', 'application/json')])
    if proxy:
        proxy_type = proxy.pop('proxy_type')
        yield json.dumps({
            'proxy_id': proxy_id,
            'proxy_type': proxy_type,
            'properties': proxy
        })
    else:
        yield json.dumps({})


@httpd.http_handler('POST', 'proxies/delete')
def handle_get_proxy(environ, start_response):
    proxy_id = environ['REQUEST_ARGUMENTS']['proxy_id'].value
    def apply(config):
        config['private_servers'].pop(proxy_id, None)
        # A deleted server must not stay pinned, or every connection would
        # spend its first attempt looking for a proxy that no longer exists.
        if config.get('default_proxy_id') == proxy_id:
            config['default_proxy_id'] = None

    config_file.update_config(apply)
    if proxy_client.default_proxy_id == proxy_id:
        proxy_client.default_proxy_id = None
    disable_proxies()
    enable_proxies()
    start_response(httplib.OK, [('Content-Type', 'text/plain')])
    return []


@httpd.http_handler('POST', 'proxies/default')
def handle_set_default_proxy(environ, start_response):
    """Pin one server as the default, or clear the pin with an empty id."""
    proxy_id = (environ['REQUEST_ARGUMENTS']['proxy_id'].value or '').strip()
    if proxy_id:
        config = config_file.read_config()
        if proxy_id not in config['private_servers']:
            start_response(httplib.OK, [('Content-Type', 'text/plain; charset=utf-8')])
            return [environ['select_text']('Proxy not found', '找不到该代理')]
        config_file.update_config(default_proxy_id=proxy_id)
        proxy_client.default_proxy_id = proxy_id
        LOGGER.info('default proxy set to %s' % proxy_id)
    else:
        config_file.update_config(default_proxy_id=None)
        proxy_client.default_proxy_id = None
        LOGGER.info('default proxy cleared')
    # The pin decides which proxy answers next, so cached per-destination
    # choices made under the old setting have to go.
    proxy_client.preferred_proxies.clear()
    # Same reason, for the exit-IP panel: it would otherwise keep showing the
    # address of the server the user just stopped preferring.
    from . import home
    home.invalidate_ip_sb()
    start_response(httplib.OK, [('Content-Type', 'text/plain')])
    return []


def to_human_readable_size(num):
    for x in ['B', 'KB', 'MB', 'GB', 'TB']:
        if num < 1024.0:
            return '%06.2f %s' % (num, x)
        num /= 1024.0

