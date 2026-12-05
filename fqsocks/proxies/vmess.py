from .helper import HelperProxy


class VmessProxy(HelperProxy):
    """VMess, optionally wrapped in TLS, WebSocket, gRPC or HTTP/2.

    Like VLESS and Hysteria2 the protocol is implemented by the fqproxy-helper
    sidecar (xray-core); this class only carries the user's settings to it and
    then behaves like an ordinary TCP upstream.
    """

    ENTRY_TYPE = 'vmess'
    PUBLIC_NAME = 'VMess'

    @classmethod
    def to_entry(cls, proxy_id, private_server):
        return {
            'id': proxy_id,
            'type': cls.ENTRY_TYPE,
            'name': private_server.get('name') or '',
            'host': private_server['host'],
            'port': int(private_server['port']),
            'uuid': private_server.get('uuid') or '',
            'cipher': private_server.get('cipher') or 'auto',
            'network': private_server.get('network') or 'tcp',
            'security': private_server.get('security') or 'none',
            'sni': private_server.get('sni') or '',
            'alpn': split_list(private_server.get('alpn')),
            'fingerprint': private_server.get('fingerprint') or '',
            'ws_path': private_server.get('ws_path') or '',
            'ws_host': private_server.get('ws_host') or '',
            'grpc_service': private_server.get('grpc_service') or '',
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
