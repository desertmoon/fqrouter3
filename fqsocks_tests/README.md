Tests for the VLESS, VMess and Hysteria2 proxies
================================================

These run under Python 2.7, the interpreter fqsocks itself targets. `stubs/`
contains the pieces the sandbox does not provide (gevent, dpkt, fqdns, fqlan,
jinja2, paramiko, M2Crypto, ssl); the tests put it on `sys.path` themselves, so
no `PYTHONPATH` is needed.

The tests drive the real code paths: `ProxyHelper` starts the actual
`fqproxy-helper` binary, and `test_forward.py` / `test_init.py` go through
`Proxy.forward` and `init_private_proxies` rather than calling the sidecar
directly.

Running
-------

The sidecar binary is needed:

    FQPROXY_HELPER=/path/to/fqproxy-helper python2.7 test_helper.py

and most tests also want the three throwaway xray servers on loopback:

    xray run -c vless-server.json   # 127.0.0.1:18443
    xray run -c hy2-server.json     # 127.0.0.1:18444
    xray run -c vmess-server.json   # 127.0.0.1:18445

`test_upstream.py` and `test_edge.py` are pure unit tests and need neither.
`cert.pem` / `key.pem` are the self-signed pair those servers use; they are
test fixtures, not secrets.

What each test covers
---------------------

| test | covers |
| --- | --- |
| `test_helper.py` | sidecar start, SOCKS5 through all three protocols, reuse of an unchanged process, restart when the proxy list changes |
| `test_forward.py` | the real `Proxy.forward` -> `do_forward` path, plus fall back when the sidecar is not running |
| `test_upstream.py` | `to_private_server` validation and field mapping for all three protocols |
| `test_init.py` | `init_private_proxies` builds the right proxy objects and `stop_proxy_helper` cleans up |
| `test_insecure.py` | the `insecure` flag really patches `AllowInsecure` (rejected without it, 200 with it) |
| `test_mixed.py` | VLESS, VMess, Hysteria2 and a legacy proxy in one config |
| `test_edge.py` | no sidecar for legacy-only configs, graceful degradation when the binary is missing, one invalid proxy not hiding a valid one |
