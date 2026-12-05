# fqrouter3

A Python 3 port of the fqrouter proxy stack: **fqsocks** (SOCKS5 proxy with
auto-failover), **manager** (Android hostapd/iptables orchestration), **fqdns**
(DNS), **fqlan** (LAN device discovery), and **fqting** (TCP RST forgery).

This rewrite keeps the original architecture, file layout, and all the proxy
protocols — Shadowsocks, GoAgent, SSH, HTTP(S), TCP smuggling, and the
VLESS + VMess + Hysteria2 sidecar (`fqproxy-helper`).

## Layout

```
fqsocks/        SOCKS5 proxy engine (Python package)
fqsocks_tests/  Python test suite (needs a running xray helper + test servers)
manager/        Android daemon: wifi, iptables, hostapd, vpn
fqdns/          DNS server/forwarder (fqdns/fqdns.py)
fqlan/          LAN device scan (fqlan/fqlan.py)
fqting/         TCP RST forging tool (fqting/fqting.py)
```

`fqsocks`, `fqdns`, `fqlan`, `fqting` and `manager` are kept as flat sibling
directories because the original code uses sibling imports (`import fqdns`,
`import wifi`, …). To run, put all of them on `sys.path`:

```bash
PYTHONPATH=fqsocks:manager:. python3 -c "import fqsocks.fqsocks, main, fqdns.fqdns"
```

## Dependencies

```bash
pip install gevent jinja2 paramiko dpkt cryptography tlslite-ng
```

`spdy` (the Python library used by the optional SPDY proxy types) is no longer
published on PyPI; `fqsocks.proxies.dynamic` wraps those imports in
`try/except`, so SPDY proxy types are simply unavailable when the library is
absent.

## What changed from the Python 2 version

- **Syntax**: `except X, e:` → `except X as e:`, `print` statements →
  `print()`, `lambda (a, b):` → `lambda item: item[0]`, octal `0666` →
  `0o666`, implicit relative imports → explicit.
- **Stdlib**: `cgi.FieldStorage` (removed in 3.14) → a tiny `urllib.parse`
  wrapper in `fqsocks.httpd`; `gevent.wsgi` → `gevent.pywsgi`;
  `gevent.signal` → `signal.signal`; `StringIO.StringIO` → `io.StringIO`;
  `httplib`/`urlparse`/`urllib2` → `http.client`/`urllib.parse`/
  `urllib.request`.
- **Crypto**: M2Crypto → `cryptography`. The Shadowsocks ciphers in
  `fqsocks/proxies/crypto/m2.py` and `rc4_md5.py` now use
  `cryptography.hazmat.decrepit.ciphers.algorithms` and `modes.CFB`. RC2-CFB
  was dropped because `cryptography`'s OpenSSL backend does not support it;
  all other legacy ciphers (AES, Blowfish, Camellia, CAST5, DES, IDEA, RC4,
  SEED, rc4-md5, table) work unchanged.
- **Bytes/str**: socket payloads that were str in Python 2 are now bytes
  (`socks5_connect`, `recv_exactly`, the `FakeClient` peeked data, the
  sibling-repo `sendto` calls).
- **Sibling repos**: `fqdns`, `fqlan`, `fqting` are imported as
  `fqdns.fqdns`, `fqlan.fqlan`, `fqting.fqting` (their modules live in
  `fqdns/fqdns.py` etc.). `fqting` creates its raw socket only when it has
  permission, so the module still imports under non-root / macOS.

## VLESS, VMess and Hysteria2

These protocols use the Go sidecar `fqproxy-helper`
(`fqrouter/proxy-tools/`) exactly as in the Python 2 version — fqsocks
launches it, reads its ready file, and forwards traffic through the
loopback SOCKS5 port it assigns. No changes were needed for Python 3.

VMess shares every transport with VLESS (tcp / tls / ws / grpc / h2 / httpupgrade)
and adds a `cipher` (`auto`, `aes-128-gcm`, `chacha20-poly1305`, `none`,
`zero`) instead of VLESS's `flow`. It has no REALITY support, because REALITY
is a VLESS-specific handshake.

VMess is deprecated upstream (xray logs a warning on startup and recommends
VLESS Encryption) but plenty of providers still publish it, so it is supported
here for interoperability.

## Subscriptions

`fqsocks/subscription.py` turns a subscription URL into a batch of private
servers. It accepts Clash YAML (`proxies:`), share links (`vless://`,
`vmess://`, `hysteria2://`, `hy2://`, `ss://`), and the
whole-document-base64-wrapped variant that many providers serve. VLESS
(including reality / ws / grpc / xhttp), VMess (both the base64-JSON and the
URI shaped `vmess://` link), Hysteria2, Shadowsocks and HTTP are importable;
trojan and wireguard are reported as unsupported rather than silently dropped.

Imported servers carry a `subscription_id`, and the subscription itself is
recorded in `config['subscriptions']`, so refreshing replaces exactly the
nodes that subscription created. The four handlers live in
`fqsocks/pages/upstream.py` (`POST subscriptions/add`, `POST
subscriptions/refresh`, `POST subscriptions/delete`, `GET subscriptions`) and
the UI is the 「添加订阅」 button next to 「添加代理」.

## Choosing which server to use

By default every new connection is served by one of the three fastest measured
servers (`proxy_client._pick_proxy_supports`), picked at random, so a fast
node does not get hammered while the others idle. That is fine for throughput
but it means you cannot say "always exit through Tokyo".

The star next to each row in the proxy list pins one server as the default:
`config['default_proxy_id']` is persisted, `_pick_proxy_supports` returns that
server whenever it is alive and not already tried for the current connection,
and the row is moved to the top of the list with a highlighted background and
a filled star. Tapping the filled star clears the pin and returns to the
latency pool. Two handlers back this: `POST /proxies/default` (empty
`proxy_id` clears) and `GET /proxies` renders the star state.

Pinning also invalidates two caches that were computed under the old setting:
`proxy_client.preferred_proxies` (per-destination choices) and the exit-IP
panel (`home.invalidate_ip_sb`). The panel then re-queries `api.ip.sb` *through
the pinned server* (`http_get_via_proxy` tries the pin alone first and only
falls back to the latency race if the pin fails), so the address it shows is
the one you actually exit through.

Note that a pinned server still loses out when it is dead or has already
failed for the connection at hand — the pin is a preference, not a lock.

## Tests

```bash
cd fqsocks_tests
FQPROXY_HELPER=/path/to/fqproxy-helper python3 test_helper.py
python3 test_forward.py test_init.py test_upstream.py test_insecure.py test_mixed.py test_edge.py
python3 test_subscription.py test_sni.py test_default_proxy.py
```

`test_helper`, `test_forward`, `test_init`, `test_insecure` require the
helper binary and the three xray test servers
(VLESS on 127.0.0.1:18443, Hysteria2 on 127.0.0.1:18444, VMess on
127.0.0.1:18445) running; `vless-server.json`, `hy2-server.json` and
`vmess-server.json` are checked in for that.
`test_subscription` and `test_default_proxy` are self-contained (parsing and
selection are pure Python and the handlers are driven against an in-memory
config); `test_sni` needs no network either.
