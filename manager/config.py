import logging

import shell


LOGGER = logging.getLogger(__name__)

def get_default_dns_server():
    """Pick an upstream DNS server for fqdns.

    Prefer an IPv4 server: IPv4 port 53 is DNAT'ed into the tunnel by
    DNS_RULES, so queries stay inside the proxy. An IPv6 server cannot be
    redirected (Android kernels ship without an ip6tables nat table), so
    choosing one would leak every lookup outside the tunnel. Only fall back to
    IPv6 when the network offers nothing else.
    """
    ipv6_server = ''
    try:
        for index in range(1, 5):
            server = shell.check_output(['getprop', 'net.dns%d' % index]).strip()
            if not server:
                continue
            if is_ipv4(server):
                return server
            if not ipv6_server:
                ipv6_server = server
        return ipv6_server
    except:
        LOGGER.exception('failed to get default dns server')
        return ''


def is_ipv4(server):
    parts = server.split('.')
    if len(parts) != 4:
        return False
    for part in parts:
        if not part.isdigit() or not 0 <= int(part) <= 255:
            return False
    return True

def configure_fqsocks(args):
    args += ['--config-file', '/data/data/fq.router2/etc/fqsocks.json']
    args += ['--ip-command', '/data/data/fq.router2/busybox']
    args += ['--ifconfig-command', '/data/data/fq.router2/busybox']
    args += ['--google-host', 'goagent-google-ip.fqrouter.com']
    args += ['--google-host', 'goagent-google-ip2.fqrouter.com']
    return args
