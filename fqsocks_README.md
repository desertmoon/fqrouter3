Motivation
==========

* improve speed and lower the cost by per-connection proxy selection, only if GFW jammed us we fallback to proxy for just that connection
* improve reliability by fall back from a pool of proxies
* improve speed by using a pool of proxies in a load balanced way

So, fqsocks is a transparent socks redirector, just like http://darkk.net.ru/redsocks/

* redirect tcp traffic to fqsocks using iptables, fqsocks will select upstream and proxy for the tcp connection
* goagent proxy (--proxy goagent,appid=abcd), ripped out from original goagent client
* http-connect proxy (--proxy http-connect,proxy_ip=1.2.3.4,proxy_port=8080)
* dynamic proxy (--proxy dynamic,type=goagent,dns_record=goagent1.fqrouter.com), change the proxy via dns
* VLESS proxy (--proxy VLESS,host=example.com,port=443,uuid=...), with optional REALITY, WS, gRPC, XHTTP
* Hysteria2 proxy (--proxy Hysteria2,host=example.com,port=443,password=...), with optional salamander obfuscation

Unique Features
===============

* detect the traffic protocol (HTTP/HTTPS), not just based on port
* for http, the first request/response will be tried with proxy, if anything goes wrong fallback to another proxy.
so, it is effective against GFW full text filtering.
the page http://zh.wikipedia.org/zh/防火长城‎ is a typical example of full text filtering (the url does not trigger to RST)
* for https, socket connect and full ssl handshake will be tried, if anything goes wrong (https certificate filtering for example), fallback to another proxy.
* built-in support goagent as proxy, without starting an seperate goagent process
* resolve proxy info from TXT dns record

Basic Usage
===========

* start fqsocks: ./fqsocks.py --outbound-ip 10.1.2.3 --listen *:1984
* redirect tcp traffic: iptables -t nat -I OUTPUT -p tcp -j REDIRECT --to-ports 1984
* key issue: how to avoid fqsocks outbound being redirected by iptables again?
* answer is outbound from 10.1.2.3 and masquerade from it: iptables -t nat -I POSTROUTING -s 10.1.2.3 -j MASQUERADE
* 10.1.2.3 is a lo alias: ifconfig lo:1 10.1.2.3 netmask 255.255.255.255

Alternatively, you can use --mark or --owner module to distinguish the fqsocks outbound traffic from others.
But use outbound ip is the most portable way, especially for android.

Proxy Selection Logic
=====================

* china ip: go directly
* dport is 80 or protocol is http: direct => http only proxy => http/https proxy
* dport is 443 or protocol is https: direct => https proxy
* direct connection failed will blacklist that ip:port for 1 minute
* blacklisted ip:port will use proxy


VLESS and Hysteria2
===================

Both protocols need QUIC and TLS 1.3, which the bundled Python 2 can not
implement, so they are tunnelled through a native sidecar process instead
(`fqproxy-helper`, built from `fqrouter/proxy-tools`). The sidecar is a single
Go binary embedding xray-core; it starts one xray instance, gives every
configured proxy its own loopback SOCKS5 inbound, and fqsocks dials that port
per proxy. One process serves any number of VLESS and Hysteria2 proxies.

The sidecar is started lazily the first time a VLESS/Hysteria2 proxy is used and
is restarted only when the proxy list changes. Its location is resolved from
`proxy_helper.path` in the config file, then `$FQPROXY_HELPER`, then a
`proxy-tools/fqproxy-helper` directory next to the running code (which is where
`android/prepare-payload.py` puts it).

In VPN mode the sidecar must not open its own sockets, because the VPN routes
every IPv4 destination into the TUN device and the handshake would be proxied
again in an endless loop. `proxy_helper.vpn` (auto-detected from whether
`manager/vpn.py` replaced the socket factory) makes the sidecar request its
sockets from Android's `VpnService` through the `fdsock2` protocol instead.

Fields accepted by the web UI:

* VLESS: host, port, uuid, security (none/tls/reality), network
  (tcp/ws/grpc/h2/xhttp), flow, sni, alpn, fingerprint, public_key, short_id and
  spider_x (REALITY), ws_path, ws_host, grpc_service, xhttp_path, xhttp_mode,
  pin_sha256, insecure
* Hysteria2: host, port, password, sni, alpn, fingerprint, pin_sha256, insecure,
  obfs (salamander) with obfs_password, up/down bandwidth, congestion and
  udp_idle_timeout

Note that a plain "allow insecure" toggle is not available for TLS in general:
upstream xray removed `allowInsecure` and wants `pinnedPeerCertSha256` instead.
fqsocks exposes the `insecure` field anyway (it patches the built protobuf
rather than going through JSON), but pinning the certificate is the better
choice.

[![Bitdeli Badge](https://d2weczhvl823v0.cloudfront.net/fqrouter/fqsocks/trend.png)](https://bitdeli.com/free "Bitdeli Badge")

