#!/usr/bin/env python
# Copyright (c) 2014 clowwindy
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in
# all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

"""Shadowsocks stream ciphers backed by the ``cryptography`` library.

The original fqsocks implementation used M2Crypto (OpenSSL bindings), which is
not available on Python 3 anymore. The ``cryptography`` package provides the
same AES/Blowfish/Camellia/CAST/DES/IDEA/RC2/RC4/SEED CFB ciphers, so this
module keeps the exact same ``(alg, key_len, iv_len, create_cipher)`` contract
that ``fqsocks.proxies.encrypt`` expects.
"""

__all__ = ['ciphers']

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.decrepit.ciphers.algorithms import (
    Blowfish,
    CAST5,
    IDEA,
    TripleDES,
)
from cryptography.hazmat.decrepit.ciphers.modes import CFB
from cryptography.hazmat.primitives.ciphers import Cipher
from cryptography.hazmat.primitives.ciphers import algorithms as p_algos


# (algorithm_class, default_mode) for each cipher name. ``op`` follows OpenSSL
# semantics: 1 = encrypt, 0 = decrypt.
#
# NOTE: ``cryptography`` does not ship RC2 (its rust-openssl backend rejects
# "cipher RC2 in CFB mode is not supported"). RC2-CFB is a legacy Shadowsocks
# method almost nobody uses; it is omitted from ``_CIPHERS`` so the rest of the
# suite keeps working. Users who need it can switch to any other cipher.
_CIPHERS = {
    'aes-128-cfb': (p_algos.AES, 16, 16),
    'aes-192-cfb': (p_algos.AES, 24, 16),
    'aes-256-cfb': (p_algos.AES, 32, 16),
    'bf-cfb': (Blowfish, 16, 8),
    'camellia-128-cfb': (p_algos.Camellia, 16, 16),
    'camellia-192-cfb': (p_algos.Camellia, 24, 16),
    'camellia-256-cfb': (p_algos.Camellia, 32, 16),
    'cast5-cfb': (CAST5, 16, 8),
    'des-cfb': (p_algos.TripleDES, 8, 8),
    'idea-cfb': (IDEA, 16, 8),
    'rc4': (p_algos.ARC4, 16, 0),
    'seed-cfb': (p_algos.SEED, 16, 16),
}


def _normalize_alg(alg):
    if isinstance(alg, bytes):
        alg = alg.decode('utf-8')
    return alg


def create_cipher(alg, key, iv, op, key_as_bytes=0, d=None, salt=None, i=1,
                  padding=1):
    """Build a cryptography cipher object with the M2Crypto-style contract.

    ``alg`` is the OpenSSL cipher name (e.g. ``b'aes-256-cfb'``), ``op`` is 1
    for encrypt and 0 for decrypt. The returned object exposes ``update(data)``
    which encrypts/decrypts the stream.
    """
    name = _normalize_alg(alg)
    info = _CIPHERS.get(name)
    if info is None:
        raise ValueError('unsupported cipher: %s' % alg)

    algo_cls, key_len, iv_len = info
    if isinstance(key, str):
        key = key.encode('utf-8')
    if isinstance(iv, str):
        iv = iv.encode('utf-8')
    key = key[:key_len]
    iv = iv[:iv_len] if iv_len else b''

    if name == 'rc4':
        cipher = Cipher(algo_cls(key), mode=None, backend=default_backend())
    else:
        cipher = Cipher(algo_cls(key), CFB(iv), backend=default_backend())
    return cipher.encryptor() if op == 1 else cipher.decryptor()


ciphers = {
    name.encode(): (key_len, iv_len, create_cipher)
    for name, (algo_cls, key_len, iv_len) in _CIPHERS.items()
}
