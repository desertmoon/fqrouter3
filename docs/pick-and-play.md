# Pick & Play：原理、实测与性能瓶颈

Pick & Play 是 fqrouter 从 2013 年就有的功能：把手机当成局域网里其他设备的网关，让它们的流量也走手机上的代理。它**不是 VPN**，不用 TUN，也不用改客户端设置——靠的是 ARP 欺骗 + 内核转发 + iptables 重定向。

本文所有数字都在一台 Android 11 设备上实测（`k65v1_64_bsp`，Magisk root，8 核，`wlan0 192.168.71.189`，Wi-Fi 5GHz 5180MHz / rssi −42 / link 292 Mbps），受害机是一台千兆有线的 Ubuntu（`192.168.71.100`）。

![Pick & Play 面板](pick-and-play-1-panel.png)

## 一、只有 root 模式才有

`fqsocks/pages/home.py:27` 的 `is_root = 0 == os.getuid()` 决定一切。`fqsocks/templates/home.html:327-370` 整块（以及左侧导航 `:259`）都包在 `{% if is_root %}` 里，非 root 模式连入口都不渲染——因为下面每一步都需要 `PF_PACKET` 原始套接字、`ip rule`、`iptables`、写 `/proc/sys/net/ipv4/ip_forward`。

## 二、三个阶段

### 1. 扫描（`fqlan/fqlan.py` 的 `scan()`，`:148`）

1. `get_default_ip_range()`（`:308`）从 `ip route` 里找 `dev <lan_iface>` 那一行，取出 `192.168.71.0/24`。
2. `ensure_mark_route(mark)`（`:354`）：`ip rule add fwmark 0xcafe lookup wlan0`。**这一步是 Android 特有的坑**：Android 把默认路由放在 per-interface 表（`table wlan0`）而不是 `main` 表，带 mark 的 socket 匹配不到任何 rule 就落到 `main` 表，那里没有默认路由，`sendto()` 直接 `ENETUNREACH`。所以要先给自己开一条规则，让后续 PTR 查询能出去。（busybox 的 `ip rule` 不接受接口名当 table，代码里优先用 `/system/bin/ip`。）
3. `list_ip(ip_range, factor)`（`:273`）展开 CIDR（只支持 /24 或更小，否则抛 `only support /24 or smaller ip range`），然后**打乱分批发**：`for j in range(2 * factor)` 每轮 `random.choice` 取 32 个地址、`gevent.sleep(0.1)`。注释写的是「random scan for apple device」——顺序扫描会被 Apple 设备的 ARP 抑制机制吃掉。
4. `arping_list(...)`（`:219`）开 `PF_PACKET/SOCK_RAW` 绑到 `(LAN_INTERFACE, ETH_TYPE_ARP)`，**一次性把整批 ARP request 全发出去**，然后 `select.select([sock], [], [sock], 0.5)` 循环收包。连续 `2 * factor` 次 0.5 秒没有任何响应才收工（= 1 秒静默窗口）。回包用 `found_set` 去重，跳过自己、跳过默认网关。
5. 对每台发现的设备 `gevent.spawn(resolve_hostname, ...)`（`:183`）：`setsockopt(SOL_SOCKET, SO_MARK=36, mark)` 后向默认网关的 53 端口发一条 PTR 查询（`<reversed-ip>.in-addr.arpa`），`select` 等 **1 秒**，拿到就填「机器名」，拿不到就留空。

实测：`192.168.71.0/24` 扫出 2 台设备（zima 板 + 一台手机），**ARP 3.1 秒收齐，总耗时 5.2 秒**（剩下的是每台设备 1 秒的 PTR 超时 + 收尾）。整个 `POST /lan/scan` 到 `is-scan-completed=true` 是 **4.10 秒墙钟、manager 进程 0.90 秒 CPU**（≈22% of one core）。

![扫描中](pick-and-play-2-scanning.png)
![扫描结果](pick-and-play-3-found.png)

> MAC 显示成 `02e04c1769d7` 这种无冒号小写十六进制，是因为 `eth_ntoa` 用的是 `binascii.hexlify`，不是 `02:e0:4c:17:69:d7`。

### 2. 欺骗（`forge()` `:84` / `send_forged_arp()` `:115`）

勾选设备后 `POST /lan/update` 会 `kill()` 旧的 forge greenlet 再起一个新的。`forge()` 建 `PF_PACKET/SOCK_RAW`，查出真网关的 IP/MAC，然后 `while True:` 每 3 秒对每个受害者发**两条** ARP reply：

| 发给 | sha | spa | tha | tpa | 效果 |
|---|---|---|---|---|---|
| 受害者 | 手机 MAC | 网关 IP | 受害者 MAC | 受害者 IP | 受害者认为「网关 = 手机」 |
| 网关 | 手机 MAC | 受害者 IP | 网关 MAC | 网关 IP | 网关认为「受害者 = 手机」 |

这就是标准的**双向 MITM**。实测：在 zima 上 `ip neigh flush dev enp3s0` 后，`192.168.71.1` 的 lladdr 从真网关的 `7c:c9:26:ef:01:fa` 变成手机的 `6a:e0:7f:6e:10:23`。

### 3. 转发与重定向

欺骗只是让包送到手机，真正把它塞进代理的是三层配合：

- `manager/wifi.py:654 setup_lo_alias()`：`ifconfig lo:1 10.1.2.3 netmask 255.255.255.255`、写 `/proc/sys/net/ipv4/ip_forward=1`、`iptables -P FORWARD ACCEPT`，并插入 `nat POSTROUTING -s 10.1.2.3/32 -j MASQUERADE` 等规则。**`teardown_lo_alias()` 必须对称清理**——残留的 MASQUERADE 会让所有连接显示来自一个不存在的 `10.1.2.3`，设备直接断网。
- `manager/main.py:47 SOCKS_RULES`：
  - `nat PREROUTING -p tcp ! -s 10.1.2.3 -j DNAT --to-destination 10.1.2.3:12345` —— 转发的 TCP 包在 PREROUTING 就被改写到本机；
  - `nat OUTPUT` 同款（覆盖手机自己发出的包）；
  - `nat OUTPUT -p tcp -d 127.0.0.1 -j ACCEPT` —— 放行本机回环，避免自噬；
  - `filter OUTPUT -p icmp --icmp-type 5 -j DROP` —— **屏蔽 ICMP redirect**，否则被欺骗的主机会收到网关的「走另一条路」提示并改回真网关，MITM 立刻失效。
- `manager/main.py:36 DNS_RULES`：`nat OUTPUT/PREROUTING -p udp --dport 53 ! -s 10.1.2.3 -j DNAT --to-destination 10.1.2.3:12345`，另有 `-m mark --mark 0xcafe -j ACCEPT` 放行带 mark 的解析（扫描用的 PTR）。
- `fqsocks/gateways/tcp_gateway.py:13 handle()` 接手 `10.1.2.3:12345` 上的连接，用 `networking.get_original_destination()`（`fqsocks/networking.py:56`，`getsockopt(SOL_IP, SO_ORIGINAL_DST=80)` + `struct.unpack('!2xH4s8x')`）还原原始目的地址，然后交给正常的 `ProxyClient` / `handle_client()` 走选路逻辑。

## 三、实测：它到底代理了什么

| 流量类型 | 结果 | 原因 |
|---|---|---|
| **TCP（80/443/任意）** | ✅ 走代理 | PREROUTING DNAT 到 `10.1.2.3:12345`，日志可见 `[192.168.71.100:xxxxx => 43.169.95.166:80 ...] picked proxy: VlessProxy[sg2.hwangliam.work:443 4.87]` |
| **UDP 53（DNS）** | ✅ 被接管 | 同样的 DNAT 规则；zima 直接查 `1.1.1.1:53` 拿到 124 字节、6 条 answer |
| **UDP 443（QUIC）** | ❌ 静默失败 | 见下 |
| **ICMP** | ⚠️ 通，但没走代理 | 被转发出去，回包经真网关直接回来 |
| **IPv6** | ❌ 完全旁路 | 见下 |

### UDP 443 / 其他 UDP 为什么不通

`fq_FORWARD` 链是空的，`FORWARD` policy 是 ACCEPT，`ip_forward=1`——看起来该通。但 `nat POSTROUTING` 里只有两条 MASQUERADE：`-s 10.24.1.0/24`（Wi-Fi 中继网段）和 `-s 10.1.2.3/32`（本机 alias）。被转发的 UDP 包源地址是 `192.168.71.100`，**两条都不匹配，于是没有 NAT**。更要命的是内核转发查的是 `main` 路由表，而 Android 的默认路由在 `table wlan0` 里——`main` 表没有默认路由，包直接被丢掉。

实测印证：zima 连发 5 个 1000 字节的 UDP 包到 `1.1.1.1:443`，手机 `tcpdump -i wlan0 "udp or arp"` 在 60 包窗口里**一个都没抓到**（只有手机自己的 DNS 和 ARP reply），zima 侧 `TimeoutError`。

**结论：Pick & Play 只代理 TCP。** 依赖 QUIC 的应用（YouTube、部分 Google 服务、HTTP/3 站点）、游戏、VoIP 要么回退到 TCP，要么直接坏掉。

### IPv6 为什么是漏洞

`manager/main.py` 的 `IPV6_BLOCK_RULES` 只挂在 **OUTPUT** 上，管的是手机自己的 IPv6，对 **FORWARD** 毫无作用。而现在的家庭网络普遍下发全局 IPv6 前缀（这台设备所在网络就下发了 `240e:b8f:...`）。被欺骗的主机只要有 IPv6 默认路由，就会优先走 IPv6，**完全绕过手机**。

实测：zima 通过 pick&play 访问 `https://api.ip.sb/geoip`，返回的仍是 `{"isp":"China Telecom","asn":4134,"ip":"240e:b8f:..."}` —— 上海电信、IPv6 地址，一点没变。同一台机器 `curl http://api.ipify.org`（纯 IPv4）才会走代理。

## 四、性能瓶颈

### 1. 吞吐：relay 相对直连只慢约 20%，不是 3.4 倍

一开始用 `bind(('10.1.2.3', 0))` 做「直连对照」量到 28–36 MB/s，误以为 relay 把带宽砍了 3.4 倍。**这个对照是错的**：`10.1.2.3` 是 loopback alias，走它绕过了 DNAT 和真实网卡的收包路径。

用同一个脚本、同一目标、同一时刻做公平对照（4 轮）：

| 路径 | 吞吐 | CPU |
|---|---|---|
| `direct wlan0`（真网卡直连） | 11.06 – 13.17 MB/s | 14.7 – 16.5 ms/MB |
| `direct bind 10.1.2.3`（loopback，仅作上限参考） | 30.46 – 36.08 MB/s | 7.0 – 8.0 ms/MB |
| `relay`（经 pick&play） | 9.74 – 10.28 MB/s | 7.5 – 9.0 ms/MB |

**relay 相对真网卡直连只慢约 20%**，瓶颈不在 fqrouter 的转发逻辑，而在 Wi-Fi 本身（292 Mbps 协商速率 ≈ 36 MB/s 理论，实测 11–13 MB/s）。

### 2. CPU：一半在内核，一半在 Python

对 manager 进程（pid 29246）连续跑 3 次 20 MB：吞吐 `9.76 / 10.89 / 11.93 MB/s`，累计 CPU **57.5 / 55.3 / 52.2 ms/MB**，其中 user 21–25 ms、sys 28–36 ms。空闲时只占 0.3% 一个核。

sys 那一半来自内核的 DNAT + 两次拷贝（网卡→socket 缓冲→Python→socket 缓冲→网卡），user 那一半是 `ProxyClient.forward()` 里两条 greenlet 的 `recv(8192)` + `sendall()` 循环，加上 `stat.Counter` 记账。

### 3. 放大缓冲区收益有限

`fqsocks/gateways/proxy_client.py:110` 的 `Client.forward()` 用的是 `recv(8192)`。改成更大的块：

| 缓冲区 | 吞吐 | CPU |
|---|---|---|
| 8192 | 7.65 MB/s | 33.5 ms/MB |
| 65536 | 10.12 – 11.97 MB/s | 47.5 – 50.5 ms/MB |
| 262144 | 9.61 – 10.86 MB/s | 43.5 – 54.5 ms/MB |

吞吐涨约 30%，但 **CPU/MB 一点没降**——说明瓶颈不是系统调用次数，而是每字节的 Python 层处理。

### 4. 纯 gevent 上限 15–18 MB/s

把 relay 剥到只剩 `gevent.server.StreamServer` + 两条 drain greenlet（socketpair，无 DNAT、无网卡）：`buf 8192` → 14.77 MB/s / 23.8 ms/MB，`65536` → 16.34 / 18.1，`262144` → 17.95 / 13.8。

所以生产路径的 9.7–10.3 MB/s 里，**纯 gevent 拷贝占掉大半开销**；剩下的差额来自 `Proxy.forward()` 的双向 greenlet 调度、`stat.Counter` 记账、`peeked_data` 处理等业务开销。想再往上走得换掉 gevent（比如 splice / `sendfile` / io_uring），或者干脆把转发交给内核（TProxy + nftables，只在必要的时候才进用户态）。

顺带排除两个猜测：
- gevent 的 `settimeout` 不是瓶颈（`settimeout(None)` 358.84 MB/s、`360` 343.93、`7` 342.38）。
- 裸 socketpair 拷贝能到 310–398 MB/s（2.4–3.6 ms/MB），内核拷贝本身极快。

### 5. 内存：没有泄漏

3 次 20 MB 传输后 manager RSS 从 56624 kB 涨到 56944 kB（+320 kB，约 +107 kB / 20 MB）。`stat.Counter` 的事件列表按 20 MB / 8 KiB = 2560 条 × ~72 字节 ≈ 180 kB 计算，与实际吻合——**增长是记账数据结构，不是泄漏**。

### 6. 建连开销：每个新连接多约 9 ms

60 次 tiny 请求：`direct bind 10.1.2.3` 15.0 ms/conn、2.00 ms CPU/conn；`relay` 24.2 ms/conn、1.67 ms CPU/conn。**多出来的 9 ms 是墙钟而非 CPU**——多一次 loopback 往返 + relay 进程被唤醒。对首屏渲染类应用（几十个并发小请求）体感明显，对下载无感。

### 7. 代理链路本身可能才是真瓶颈

20 MB 走 `speed.cloudflare.com`：2.84 MB/s，manager CPU 只有 **7 ms/MB（2% of one core）**。这时候瓶颈完全在远端节点带宽，本机连热身都没热起来。

## 五、结论与改进方向

**原理一句话**：ARP 双向欺骗把受害机变成「网关是手机」，再用 PREROUTING DNAT 把 TCP 劫持到本机 `10.1.2.3:12345`，由 `tcp_gateway` 用 `SO_ORIGINAL_DST` 还原目的地址后走正常选路。

**主要问题按严重程度排序**：

1. **只代理 TCP**。UDP 443 静默失败，IPv6 完全旁路。这两条让「整台设备都能翻墙」这个承诺在现代网络上基本不成立。
2. **IPv6 旁路是安全/隐私问题**：用户以为流量走了代理，实际 IPv6 直连。
3. **清理必须绝对可靠**。`teardown_lo_alias()` 残留会让设备断网；`forge` 残留会让受害机断网（网关 MAC 指向一台不再转发的手机）。
4. **性能不是主要问题**：relay 只比直连慢 20%，CPU 一半在 sys。真正的优化空间是换掉 gevent 的逐块拷贝，但收益上限也就 1.5 倍左右。

**可以做的**：

- 给 FORWARD 补一条 MASQUERADE（`-s 192.168.71.0/24 -o wlan0 -j MASQUERADE`），至少让 UDP 能通（虽然还是不走代理，但不会静默坏掉）；或者干脆对 UDP 443 发 ICMP port-unreachable，逼客户端回退 TCP。
- 欺骗时同时下发 IPv6 RA/NA 污染，或在受害机侧不可行时**在 UI 上明确提示「此功能只覆盖 IPv4 TCP」**。
- `fq_FORWARD` 链目前是空的，可以在这里做真正的分流与限速。
- 把 `recv(8192)` 提到 64 KiB（+30% 吞吐，代价是延迟略增）。
