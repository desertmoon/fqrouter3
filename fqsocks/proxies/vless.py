from .helper import HelperProxy


class VlessProxy(HelperProxy):
    """VLESS, optionally wrapped in TLS, REALITY, WebSocket, gRPC or XHTTP.

    The protocol itself is implemented by the fqproxy-helper sidecar (xray-core);
    this class only carries the user's settings to it and behaves like an
    ordinary TCP upstream afterwards.
    """

    ENTRY_TYPE = 'vless'
    PUBLIC_NAME = 'VLESS'

    @classmethod
    def to_entry(cls, proxy_id, private_server):
        return {
            'id': proxy_id,
            'type': cls.ENTRY_TYPE,
            'name': private_server.get('name') or '',
            'host': private_server['host'],
            'port': int(private_server['port']),
            'uuid': private_server.get('uuid') or '',
            'flow': private_server.get('flow') or '',
            'network': private_server.get('network') or 'tcp',
            'security': private_server.get('security') or 'none',
            'sni': private_server.get('sni') or '',
            'alpn': split_list(private_server.get('alpn')),
            'fingerprint': private_server.get('fingerprint') or '',
            'public_key': private_server.get('public_key') or '',
            'short_id': private_server.get('short_id') or '',
            'spider_x': private_server.get('spider_x') or '',
            'ws_path': private_server.get('ws_path') or '',
            'ws_host': private_server.get('ws_host') or '',
            'grpc_service': private_server.get('grpc_service') or '',
            'xhttp_path': private_server.get('xhttp_path') or '',
            'xhttp_mode': private_server.get('xhttp_mode') or '',
            'pin_sha256': private_server.get('pin_sha256') or '',
            'insecure': to_bool(private_server.get('insecure')),
        }


def split_list(value):
    if not value:
        return []
    return [item.strip() for item in value.split(',') if item.strip()]


def to_bool(value):
    if isinstance(value, bool):
        return value
    return str(value).lower() in ('1', 'true', 'yes', 'on')
