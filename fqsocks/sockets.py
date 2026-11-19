# -*- coding: utf-8 -*-
"""Sockets that accept extra attributes.

fqsocks attaches bookkeeping to sockets: ``stat.opened()`` wraps ``sock.close``
and ``ProxyClient.create_tcp_socket`` stores ``sock.counter``. Under Python 2
this worked because gevent's socket class was a plain instance; under Python 3
both the stdlib and gevent socket classes declare ``__slots__``, so the
instances have no ``__dict__`` and both operations fail with
``AttributeError: 'socket' object attribute 'close' is read-only``.

A subclass that does not declare ``__slots__`` gets a ``__dict__`` back, so all
outbound sockets are created through this module instead of ``socket.socket``.
"""
import os
import socket

__all__ = ['Socket', 'create', 'fromfd']


class Socket(socket.socket):
    """A socket that can carry a ``counter`` attribute and a wrapped ``close``."""


def create(family=socket.AF_INET, type=socket.SOCK_STREAM, proto=0):
    return Socket(family, type, proto)


def fromfd(fd, family=socket.AF_INET, type=socket.SOCK_STREAM, proto=0):
    """Like socket.fromfd: takes ownership of a *copy* of fd.

    The stdlib socket.fromfd() calls dup() and leaves the caller's fd open, so
    callers such as manager/vpn.py close the original right afterwards. We must
    dup() for the same reason -- passing fileno=fd directly would make that
    close() invalidate the socket and libev then trips over a stale fd in its
    poll set (assertion "poll found invalid fd in poll set" failed).
    """
    return Socket(family, type, proto, fileno=os.dup(fd))
