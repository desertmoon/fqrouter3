"""TLS context factory that understands gevent sockets.

Under gevent, ``socket.socket`` is gevent's own class and is *not* a
``_socket.socket`` subclass.  The stdlib ``ssl.SSLSocket`` refuses to wrap such
a socket once it is connected::

    TypeError: _wrap_socket() argument 'sock' must be _socket.socket, not SSLSocket

An unconnected socket slips past that check, which is why a quick probe can
look healthy while every real connection fails.

``gevent.ssl.SSLContext`` knows how to wrap gevent sockets, so it is used
whenever gevent is importable.  Note that ``gevent.ssl.create_default_context()
`` still returns the *stdlib* context, so the context has to be constructed
explicitly.
"""
import ssl as _ssl

try:
    from gevent import ssl as _gevent_ssl
except ImportError:  # pragma: no cover - only when gevent is absent
    _gevent_ssl = None


def create_context(verify=False):
    """Return a client TLS context usable with the sockets this process creates.

    :param verify: verify the peer certificate.  Callers that tunnel through a
        proxy they do not control pass False; everything else should pass True.
    """
    if _gevent_ssl is None:
        context = _ssl.create_default_context()
    else:
        context = _gevent_ssl.SSLContext(_gevent_ssl.PROTOCOL_TLS_CLIENT)
        try:
            context.load_default_certs()
        except Exception:
            # Without a reachable CA bundle verification cannot work, but that
            # must not stop an unverified connection from being made.
            pass
    if verify:
        context.check_hostname = True
        context.verify_mode = _ssl.CERT_REQUIRED
    else:
        context.check_hostname = False
        context.verify_mode = _ssl.CERT_NONE
    return context


def wrap_socket(sock, server_hostname=None, verify=False):
    """Wrap an already connected socket for TLS."""
    return create_context(verify).wrap_socket(sock, server_hostname=server_hostname)
