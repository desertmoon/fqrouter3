# -*- coding: utf-8 -*-
import http.client as httplib
import json
import logging
import os.path
import time

import gevent
import jinja2

from .. import httpd
from ..gateways import proxy_client
from .. import config_file
from ..gateways import http_gateway
from . import downstream
from .. import networking
from . import upstream
HOME_HTML_FILE = os.path.join(os.path.dirname(__file__), '..', 'templates', 'home.html')
LOGGER = logging.getLogger(__name__)

@httpd.http_handler('GET', '')
@httpd.http_handler('GET', 'home')
def home_page(environ, start_response):
    with open(HOME_HTML_FILE) as f:
        template = jinja2.Template(f.read())
    start_response(httplib.OK, [('Content-Type', 'text/html')])
    is_root = 0 == os.getuid()
    args = dict(
        _=environ['select_text'],
        domain_name=environ.get('HTTP_HOST') or '127.0.0.1:2515',
        tcp_scrambler_enabled=proxy_client.tcp_scrambler_enabled,
        google_scrambler_enabled=proxy_client.google_scrambler_enabled,
        https_enforcer_enabled=proxy_client.https_enforcer_enabled,
        china_shortcut_enabled=proxy_client.china_shortcut_enabled,
        direct_access_enabled=proxy_client.direct_access_enabled,
        prefers_private_proxy=proxy_client.prefers_private_proxy,
        config=config_file.read_config(),
        is_root=is_root,
        default_interface_ip=networking.get_default_interface_ip(),
        http_gateway=http_gateway,
        httpd=httpd,
        spi_wifi_repeater=downstream.spi_wifi_repeater if is_root else None,
        now=time.time(),
        hosted_domain_enabled=networking.DNS_HANDLER.enable_hosted_domain)
    html = template.render(**args).encode('utf8')
    return [html]


NOTICE_HTML_FILE = os.path.join(os.path.dirname(__file__), '..', 'templates', 'notice-ip.html')
IP_SB_URL = 'https://api.ip.sb/geoip'
IP_SB_TIMEOUT = 8
# api.ip.sb answers 403 to the default "Python-urllib/3.x" agent, so send
# something of our own instead.
IP_SB_USER_AGENT = 'fqrouter3/3.0.0'
# The panel is decoration: it is fine to show a slightly stale exit IP rather
# than make the user wait. A cold lookup through a VPN-mode helper takes tens
# of seconds, so the first answer is cached and later requests are served from
# cache while a background greenlet refreshes it.
IP_SB_CACHE_TTL = 30
_ip_sb_cache = {'at': 0, 'data': None, 'refreshing': False}


@httpd.http_handler('GET', 'notice')
def get_notice(environ, start_response):
    """The panel at the bottom of the home page.

    It used to redirect to an ad iframe hosted on fqrouter's CDN, which is long
    gone. The replacement shows the current exit IP, which is the thing people
    actually want to know after switching proxies.
    """
    with open(NOTICE_HTML_FILE, 'rb') as f:
        html = f.read()
    start_response(httplib.OK, [
        ('Content-Type', 'text/html; charset=utf-8'),
        ('Cache-Control', 'no-cache, no-store, must-revalidate'),
        ('Pragma', 'no-cache'),
        ('Expires', '0')])
    return [html]


def _lookup_ip_sb():
    """Query ip.sb through a proxy. Returns the panel payload or raises."""
    body = proxy_client.http_get_via_proxy(IP_SB_URL, timeout=IP_SB_TIMEOUT)
    data = json.loads(body.decode('utf-8'))
    return {
        'ip': data.get('ip') or '',
        'country': data.get('country') or '',
        'isp': data.get('isp') or data.get('organization') or '',
    }


def _refresh_ip_sb():
    try:
        _ip_sb_cache['data'] = _lookup_ip_sb()
        _ip_sb_cache['at'] = time.time()
    except Exception as e:
        LOGGER.warning('failed to refresh %s: %s' % (IP_SB_URL, e))
    finally:
        _ip_sb_cache['refreshing'] = False


def invalidate_ip_sb():
    """Forget the cached exit IP and start a fresh lookup.

    Called when the user pins another default server: the panel is supposed to
    answer "where do I come out now", so keeping the old address until the TTL
    expires would be actively misleading.
    """
    _ip_sb_cache['data'] = None
    _ip_sb_cache['at'] = 0
    if not _ip_sb_cache['refreshing']:
        _ip_sb_cache['refreshing'] = True
        gevent.spawn(_refresh_ip_sb)


@httpd.http_handler('GET', 'notice/ip')
def get_notice_ip(environ, start_response):
    """Resolve the exit IP for notice-ip.html.

    The page cannot call ip.sb itself: it is served from 127.0.0.1, which the
    webview treats as an insecure origin, so https://api.ip.sb/ would be
    blocked as mixed content. The app process already sits inside the tunnel,
    so the lookup happens here and the page stays a dumb renderer.
    """
    start_response(httplib.OK, [
        ('Content-Type', 'application/json; charset=utf-8'),
        ('Cache-Control', 'no-cache, no-store, must-revalidate')])
    cached = _ip_sb_cache['data']
    stale = time.time() - _ip_sb_cache['at'] > IP_SB_CACHE_TTL
    if cached is not None:
        if stale and not _ip_sb_cache['refreshing']:
            _ip_sb_cache['refreshing'] = True
            gevent.spawn(_refresh_ip_sb)
        return [json.dumps(cached).encode('utf-8')]
    # Nothing cached yet. A cold lookup takes tens of seconds through a VPN-mode
    # helper, which is far longer than this panel deserves to block the page,
    # so start it in the background and let the page poll instead.
    if not _ip_sb_cache['refreshing']:
        _ip_sb_cache['refreshing'] = True
        gevent.spawn(_refresh_ip_sb)
    return [json.dumps({'pending': True}).encode('utf-8')]
