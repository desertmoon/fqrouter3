from .helper import HelperProxy
from .vless import split_list, to_bool


class Hysteria2Proxy(HelperProxy):
    """Hysteria2, a QUIC based protocol with optional salamander obfuscation.

    Implemented by the fqproxy-helper sidecar (xray-core); see vless.py for the
    division of labour.
    """

    ENTRY_TYPE = 'hysteria2'
    PUBLIC_NAME = 'HY2'

    @classmethod
    def to_entry(cls, proxy_id, private_server):
        return {
            'id': proxy_id,
            'type': cls.ENTRY_TYPE,
            'name': private_server.get('name') or '',
            'host': private_server['host'],
            'port': int(private_server['port']),
            'password': private_server.get('password') or '',
            'sni': private_server.get('sni') or '',
            'alpn': split_list(private_server.get('alpn')),
            'fingerprint': private_server.get('fingerprint') or '',
            'pin_sha256': private_server.get('pin_sha256') or '',
            'insecure': to_bool(private_server.get('insecure')),
            'obfs': private_server.get('obfs') or '',
            'obfs_password': private_server.get('obfs_password') or '',
            'up': private_server.get('up') or '',
            'down': private_server.get('down') or '',
            'congestion': private_server.get('congestion') or '',
            'udp_idle_timeout': to_int(private_server.get('udp_idle_timeout')),
        }


def to_int(value):
    """Parse an optional integer form field, ignoring anything unparsable."""
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0
