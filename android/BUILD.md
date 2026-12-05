# fqrouter3 Android arm64 构建说明

构建产物：`fqrouter3-arm64-v3.2.3.apk`（包名 `fq.router2`，versionCode 323，minSdk 24 / targetSdk 34，仅 arm64-v8a）。

## 设计要点

- **Java 壳**：复制自原版 `fqrouter/android`，剥离了 google-analytics / android-support-v4 外部 jar 依赖
  （`MainActivity`、`MainSettingsActivity`、`ExitService` 中的 GA/support 代码已删除），
  `NotificationCompat` 换成平台 `Notification.Builder`（含 API 23+ `FLAG_IMMUTABLE`）。
- **Python 运行时**：Termux `python 3.14.10` aarch64 .deb + 30 个依赖 deb（openssl、ncurses、readline、
  libev、greenlet、cryptography、bcrypt、pynacl、pycryptodomex、libsodium、libc++ 等），
  提取后用 `build-tools/patch_runpath.py` 把所有 ELF 的
  `DT_RUNPATH /data/data/com.termux/files/usr/lib` 改写为 `/data/data/fq.router2/python/lib`。
- **gevent**：无预编译 Android arm64 版本（PyPI/TUR 都没有），用 NDK
  `aarch64-linux-android24-clang` 直接编译 sdist 里 Cython 预生成的 C 文件，
  只构建 `gevent.libev.corecext`（libev 内嵌，`LIBEV_EMBED=1 -DEV_STANDALONE=1`），
  输出 `gevent/libev/corecext.cpython-314-aarch64-linux-android.so`；
  其余 14 个 `_gevent_c*` 加速器由 `PURE_PYTHON=1`（在 `ShellUtils.pythonEnv()` 设置）跳过。
- **busybox**：GitHub 静态 arm64 busybox 在本网络不可达；APK 里的 `assets/busybox` 是 Termux 动态
  busybox launcher（RUNPATH 已 patch，依赖 `python/lib/libbusybox.so.1.38.0`）。
  为消除"解压 payload 前 busybox 无法运行"的鸡生蛋问题，`Deployer` 增加：
  - `javaUnzipPayload()`：`ZipInputStream` 纯 Java 解压回退（busybox 失败时自动启用）；
  - `deleteRecursively()`：递归 Java 删除替代 `busybox rm -rf`（update 路径也无需 busybox）。
- **payload.zip**（33MB，~3038 条目）：符号链接已解引用（Java 解压不重建符号链接，
  `python/bin/python` 是完整 ELF 副本；`Deployer.makePayloadExecutable()` 负责补 exec 位）。
  布局：`python/`（运行时+stdlib+site-packages）、`manager/`、`fqsocks/`、`fqdns/`、`fqlan/`、
  `fqting/`、`proxy-tools/fqproxy-helper`（arm64 Go sidecar，VLESS/VMess/HY2）、`wifi-tools/`（占位）。
  运行时 `PYTHONPATH=/data/data/fq.router2:...`，因此 fqrouter3 代码包放在 payload 根。
- **W^X / targetSdk 34**：Android 10+ 只允许对 `apk_data_file`（即 `nativeLibraryDir`）执行
  `execute_no_trans`，`app_data_file` 没有该权限且拒绝被 dontaudit（logcat 里看不到 AVC）。
  因此三个真正被 `execve` 的 ELF 以 `lib*.so` 的名字打进 `lib/arm64-v8a/`，由安装器解到
  `nativeLibraryDir`：
  - `libfqpython.so`（= `python/bin/python3.14`，Termux 瘦 launcher）
  - `libfqbusybox.so`（= `python/bin/busybox`）
  - `libfqproxyhelper.so`（= `proxy-tools/fqproxy-helper`，30MB Go sidecar）
  `utils/NativeBin.java` 在 `Application.onCreate` 里把这些目标用 `Os.symlink` 链回历史路径
  （`/data/data/fq.router2/busybox`、`python/bin/{python,python3,python3.14,busybox,ash}`、
  `proxy-tools/fqproxy-helper`），所以 Python 侧 30 多处硬编码路径无需改动。
  **重装 APK 后 `nativeLibraryDir` 会变，`link()` 必须比对 `Os.readlink` 的旧值并重新链接**，
  否则符号链接悬空、`copyBusybox()` 抛 `busybox symlink is missing`。
  **不要用 `getCanonicalPath()` 执行 busybox**——解析到 `libfqbusybox.so` 会让 busybox 的
  `argv[0]` basename 变成 `libfqbusybox.so`，报 `applet not found`。
- **网络接口枚举**：Android 14 对普通 app 关闭了所有途径 —— `socket.if_nameindex()` 返回 EACCES，
  `/proc/net/dev`、`/proc/net/route`、`/sys/class/net` 不可读，`/system/bin/ip` 无法 bind netlink。
  所以 `LaunchService.getLocalIpAddress()` 用 `ConnectivityManager`（`getActiveNetwork` +
  `getLinkProperties` + `getLinkAddresses`，公开 API）取局域网 IPv4，通过
  `FQROUTER_LOCAL_IP` 环境变量传给 manager；`fqlan.get_default_interface_ip()` 优先读它。
  没有这个变量时页面上的「本页面可以远程访问」会退化成「无网络」。
- **其它注入给 Python 的环境变量**（`ShellUtils.pythonEnv()` + `LaunchService.executeManager()`）：
  `FQROUTER_BUSYBOX`、`FQROUTER_PYTHON`、`FQPROXY_HELPER`（指向 nativeLibraryDir 里的真实文件）、
  `FQROUTER_APN_NAME`、`FQROUTER_LOCAL_IP`、`PYTHONHOME`、`PYTHONPATH`、`LD_LIBRARY_PATH`、
  `TMPDIR`、`SSL_CERT_FILE`、`SSL_CERT_DIR`、`PURE_PYTHON=1`、`GEVENT_PURE_PYTHON=1`。
- **targetSdk 34 必需项**：`NotificationChannel`（`MainActivity.ensureNotificationChannel`）、
  `POST_NOTIFICATIONS` 运行时请求、12 处 `registerReceiver` 走 `Receivers.register`
  （SDK≥33 用 `RECEIVER_NOT_EXPORTED`）、`SocksVpnService` 的 `PendingIntent` 加 `FLAG_IMMUTABLE`、
  manifest 里 `.MainActivity`/两个 receiver 显式 `android:exported`。

## 构建步骤（均在 macOS 上执行过一次，脚本见 build-tools/）

1. 下载 Termux main aarch64 Packages 索引，解析并下载 python + 依赖 deb（SHA256 校验）。
2. `build-tools/extract_deb.py`：解析 ar 格式（BSD ar 处理不了 Termux deb 的尾部斜杠成员名），
   把 `data/data/com.termux/files/usr/` 重定位到 `usr/`，符号链接目标同步改写。
3. NDK 交叉编译 gevent corecext（命令见 git 历史 / 上文"设计要点"）。
4. 组装 `payload/` 目录：runtime-root/usr → `python/`，host venv 纯 Python 包
   （gevent 树去 .so、jinja2、markupsafe、yaml、dpkt、paramiko、tlslite、zope、six）
   → `python/lib/python3.14/site-packages/`，fqrouter3 代码 → 根目录。
5. `build-tools/patch_runpath.py` 修补 payload 内全部 ELF。
6. `cd payload && zip -r ../payload.zip ...`（不要 `-y`），复制到 `assets/payload.zip`，
   `assets/busybox` 复制自 `payload/python/bin/busybox`。
7. 编译 Java：
   ```
   BT=/opt/homebrew/share/android-commandlinetools/build-tools/34.0.0
   SDK=/opt/homebrew/share/android-commandlinetools/platforms/android-34/android.jar
   PROJ=fqrouter3/android
   aapt package -f -m -J gen -M $PROJ/AndroidManifest.xml -S $PROJ/res -I $SDK --auto-add-overlay
   javac -source 8 -target 8 -bootclasspath $SDK -cp $SDK -d classes @sources
   d8 --min-api 24 --lib $SDK --output dex @class-files
   ```
8. 打包签名：
   ```
   aapt package -f -M AndroidManifest.xml -S res -I $SDK -A assets -F unsigned.apk
   (cd dex && zip -q -X unsigned.apk classes.dex)   # dex 必须在 APK 根目录
   zip -q -X unsigned.apk lib/arm64-v8a/*.so        # aapt 不会自动收 lib/
   zipalign -f -p 4 unsigned.apk aligned.apk
   keytool -genkeypair -keystore fqrouter3.keystore -alias fqrouter3 ...
   apksigner sign --ks fqrouter3.keystore --out fqrouter3-arm64-v3.2.3.apk aligned.apk
   ```

## 设备验证（最终）

华为 VOG-AL00（P30 Pro，Android 10，arm64-v8a），安装后经隧道访问：

| 目标 | 结果 |
| --- | --- |
| **www.google.com（Google 主页）** | **302 → google.com.hk → 200 OK，含搜索框，9.6s / 3 跳** |
| example.com:80 | 200 OK 1.8–3.7s |
| www.baidu.com:80 | 200 OK 0.06–0.10s |
| www.google.com:443 (`/generate_204`) | 204 No Content 2.1–4.3s |
| api.ipify.org:443 | 200 OK 3.1–4.5s |
| www.youtube.com:443 | 200 OK 2.7s |
| twitter.com:443 | 301 5.3s |
| github.com:443 | 200 OK 9.8s |

代理列表 20/20 行全部显示，实时流量计数正常。
`fqsocks_tests/` 7/7 通过。

Google 主页检查脚本：[`fqsocks_tests/probe_google_homepage.py`](../fqsocks_tests/probe_google_homepage.py)。
Google 对裸 `GET https://www.google.com/` 会 302 到区域首页（本网络是
google.com.hk），所以脚本会跟随最多 6 跳，只有最终 200 **且页面里真的有搜索框**
才算通过 —— 否则一个重定向空壳也能“通过”，什么也证明不了。

### 默认不启用公共代理

`public_servers` 的两个开关（`goagent_enabled` / `ss_enabled`）默认都是 `False`。
它们指向的目录 `proxies.dyn.fqrouter.com` 早已停止解析，2013 年那批共享节点也早就没了。

光把默认值改成 `False` 不够：`init_proxies()` 原本**不看开关**，照样去解析目录名，
失败后按 2/4/8/…/128 秒退避重试 8 次，最后打 `proxies init failed` —— 用户什么都没开，
启动却要陪着等几分钟。所以在 `init_proxies()` 开头加了早退：

```python
if not (goagent_public_servers_enabled or ss_public_servers_enabled):
    LOGGER.info('public servers disabled, skipping proxy directory')
    return
```

`last_refresh_started_at` 故意保持 `-1`：`refresh_proxies()` 把这个值当成"目录还没加载好"
而退避，正好是我们要的——公共目录和 https-enforcer 黑名单都挂在 `dyn.fqrouter.com` 上，
两个都不解析，主动 refresh 只会多打一次无用查询。

`load_more_goagent_proxies()` 里的自动补货也加了同样的开关判断。

设备验证（`probe_public.py`）：

| 场景 | 目录查询次数 | refresh 次数 |
| --- | --- | --- |
| 两个开关都关 | 0 | 0 |
| 打开 goagent | 1 | 1 |

私有节点照常初始化，隧道不受影响（Google 主页 1 跳 200 OK）。

### 底部面板改成 ip.sb 出口 IP

原来首页底部的 iframe 指向 `/notice`，那个 handler 去 `resolve_txt('en.url.notice.fqrouter.com')`
拿跳转地址，失败就 302 到 `https://s3.amazonaws.com/fqrouter-notice/index.html`——
两个域名都早就不存在了，所以那一块一直是空的。

现在它显示当前出口 IP：

- `fqsocks/templates/notice-ip.html`：纯静态页面 + 一段 XHR，只负责渲染。
- `GET /notice`：直接把这个 HTML 读出来返回，不再做任何 DNS 查询。
- `GET /notice/ip`：返回 `{"ip":..,"country":..,"isp":..}`，失败时返回 `{"error":..}`。

两个坑值得记下来：

1. **页面自己不能去查 ip.sb。** iframe 的内容来自 `127.0.0.1`，webview 把它当不安全来源，
   `https://api.ip.sb/` 会被当成混合内容拦掉。所以查询放在 app 进程里做，页面只当渲染器。
2. **app 进程直连也查不到。** Android 对 VPN 应用自身进程有豁免，manager 里的 `urlopen`
   走的是运营商直连，`api.ip.sb:443` 直接握手超时（设备实测 10s timeout）。
   所以 `/notice/ip` 必须走隧道：`proxy_client.http_get_via_proxy()` 连本机 helper 的
   loopback SOCKS 端口，再发 CONNECT + GET。同一时刻设备直连是超时，走 HKG-WS-CF 节点
   拿到 `{"ip":"104.28.215.68"}`。

另外两个坑：

- `api.ip.sb` 对默认的 `Python-urllib/3.x` User-Agent 返回 **403**，
  换成 `fqrouter3/3.0.0` 才给数据（curl 空 UA 也能过，说明它过滤的是那个特定标识）。
- `api.ip.sb` 的响应是 **chunked**，没有 `Content-Length`。直接把原始字节丢给 `json.loads()`
  会报 `Extra data: line 2 column 1 (char 5)`——解析器把第一行分块长度当数字读掉了。
  `proxy_client.decode_chunked()` 负责拆掉分块框架。

还有一处启动竞态：面板在首页出现的瞬间就发 XHR，那时 helper 往往还没把节点端口 bind 好，
`proxies` 是空的，`http_get_via_proxy()` 抛 `no proxy available`。页面因此加了
4 次 / 4 秒间隔的重试，期间显示"代理尚未就绪，重试中"。

设备实测（华为 VOG-AL00，隧道已起，出口走 HKG-WS-CF）：

```
notice     : 200 text/html; charset=utf-8 4169 bytes 0.01s
notice/ip  : {"ip": "104.28.215.68", "country": "Hong Kong", "isp": "Cloudflare Warp"}
```

同一时刻设备直连 `api.ip.sb:443` 是 10 秒握手超时、`:80` 也是超时，对比很明确。

### 复现启动方式（adb）

Android 10 上 `am force-stop` 之后 `am start` 会被延迟到屏幕解锁；
屏幕亮着且已解锁时 `adb shell am start -n fq.router2/.MainActivity` 可正常冷启动，
不需要点图标。若 `mScreenLocked=true` 则必须先解锁。

### 面板不再阻塞页面（后台查询 + 缓存）

改完后 `/notice/ip` 在真机上仍要 25 秒才返回，原因不是 TLS 慢，而是 VPN 模式下每个
出站 dial 都要经过 Java 侧的 `protect()` 保护 socket：独立 probe 里
`http_get_via_proxy()` 只要 8.05 秒（等于 timeout 值），而在 app 里同一函数因为
`SPI['create_tcp_socket']` 被 `manager/vpn.py` 换成 fdsock2 版本而更慢。20 个候选里
16 个是 IPv6-only 死节点，冷启动时每个都要等满一个 timeout。

结论：这个面板只是装饰，不该让用户等。改成

- 模块级缓存 `_ip_sb_cache = {'at': 0, 'data': None, 'refreshing': False}`，
  `IP_SB_CACHE_TTL = 30`；
- 有缓存就直接返回（过期则顺手 `gevent.spawn(_refresh_ip_sb)` 后台刷新）；
- 没有缓存时**立刻**返回 `{"pending": true}` 并在后台发起查询；
- `notice-ip.html` 收到 `pending` 时不消耗重试次数，改为每 4 秒轮询，
  上限 `MAX_PENDING_POLLS = 25`（约 100 秒）后显示"查询超时"。

真机验证（华为 VOG-AL00，VPN 已起，`tun0 = 10.25.1.1/24`）：

| 请求 | 耗时 | 内容 |
|---|---|---|
| `/ping` | 0.01s | `VPN PONG/3.0.0` |
| `/notice` | 0.01s | 4875 字节页面 |
| `/notice/ip` 首次 | 0.00s | `{"pending": true}`（73 字节） |
| `/notice/ip` 后台完成后再取 | 0.04s | `{"ip": "104.28.215.68", "country": "Hong Kong", "isp": "Cloudflare Warp"}` |

首页底部截图确认渲染：大字 `104.28.222.43` + `Singapore · Cloudflare Warp` +
「在 ip.sb 查看详情」，与改造前 25 秒白屏形成对比。

冷启动时段日志会先出现一次 `failed to refresh ...: no proxy available`
（helper 端口还没 bind 完），下一次后台刷新即成功——这正是把查询放到后台队列
而不是同步阻塞的价值。

**踩坑记录**：第一版没有做缓存，而是给 handler 加了计时日志。日志证实
`failed to query ... after 25.06s` 与 `/ping`、`/notice` 的 0.02 秒形成鲜明对比，
但那次排查中最有价值的对照是设备上单独运行 `probe_t.py`（直接调
`http_get_via_proxy`，8.05 秒、ticker 81 次）——它把"SSL 阻塞"这个猜测彻底排除，
证明剩下的时间花在 helper 的出站路径上。

### 统一 TLS 上下文（`fqsocks/tls.py`）

gevent 打补丁后 `socket.socket` 不是 `_socket.socket` 的子类，stdlib `ssl` 无法包裹
**已连接**的 gevent socket（`TypeError: _wrap_socket() argument 'sock' must be
_socket.socket`）。未连接的 socket 会跳过这个检查，所以早期的快速探针误报健康。
`gevent.ssl.SSLContext(gevent.ssl.PROTOCOL_TLS_CLIENT)` 可以包裹；注意
`gevent.ssl.create_default_context()` 返回的仍是 stdlib context，不能用。

新增 `fqsocks/tls.py` 提供 `create_context(verify=False)` / `wrap_socket(...)`，
`proxy_client.py`、`http_connect.py`、`http_relay.py`、`google_http_try.py`、
`goagent.py` 的 `ssl.wrap_socket` / `ssl.create_default_context` 全部改为走它。
`grep -rn "ssl.wrap_socket\|create_default_context" --include=*.py fqsocks/ manager/
| grep -v tls.py` 现在无输出。

## 已知限制 / TODO

- WiFi AP 模式（wifi-tools、hostapd 相关）未移植，`wifi-tools/` 是占位目录（仅满足
  `Deployer.isPayloadComplete()` 检查）。
- `http_relay.py`、`google_http_try.py`、`goagent.py`、`spdy_*` 仍含 py3 已移除的
  `ssl.wrap_socket`，未被主流程触发。
- vmess / wireguard 未实现（同原版）。
- Android 10+ 后台启动限制：`am force-stop` 之后通过 monkey/am 冷启动会在
  `LaunchService.execute` 抛 `IllegalStateException: Not allowed to start service`
  （uid 处于 stopped 状态）；用户桌面点图标启动正常。真机测试请用图标启动，勿 force-stop 后 monkey。

## 真机验证记录（2026-11-16，华为 VOG-AL00，Android 10，arm64）

1. `adb install` 成功；首次启动：busybox 解压 payload（或 Java 回退解压）→ 部署 ~96MB 完成，
   `payload.zip` 按设计自动删除，`python/manager/fqsocks/fqdns/fqlan/fqting/proxy-tools` 就位。
2. **Python 3.14.10 Termux 运行时在设备上直接跑通**（PYTHONHOME/PYTHONPATH/LD_LIBRARY_PATH 生效）。
3. 真机暴露的 3 个问题及修复（已全部进 APK）：
   - `cryptography/_rust.abi3.so` 运行时 import `_cffi_backend`：Termux 无 python-cffi 包，
     用 NDK 交叉编译 cffi 2.1.1 `src/c/_cffi_backend.c` →
     `_cffi_backend.cpython-314-aarch64-linux-android.so`（NEEDED libffi.so，RUNPATH 指向 python/lib），
     纯 Python 部分从 host venv 复制；
   - paramiko 5.1.0 `metadata.version("paramiko")` 需要 dist-info：把 host venv 全部
     纯 Python 包的 `*.dist-info` 目录打进 site-packages；
   - `fqdns.test_upstreams()` 探活全部上游失败后 `sys.exit(1)` 杀整个进程：VPN 模式启动时
     VPN 服务尚未建立（fdsock2 ECONNREFUSED），探活必然失败——改为告警并保留默认上游列表
     （查询路径运行时会重试并惩罚失败上游）。
4. 剩余验证：manager 完整启动（httpd ping → onLaunched → VpnService consent → TUN+fdsock2 →
   `read_tun_fd_until_ready` 拿到 fd → redirect_tun_traffic）待解锁设备后点图标验证。

## 隧道内 HTTPS 修复（SNI 分片）

设备上 80 端口正常、443 全部在 8 毫秒内失败，日志里 443 的连接**不带主机名**
（`[10.25.1.100:34758 => 157.240.7.20:443]`），而 80 的带
（`=> 157.240.7.20:80 www.google.com`）。

根因：`fqsocks/gateways/proxy_client.py` 的 `peek_data()` 只 `recv(8192)` 一次，
而现代 TLS 1.3 ClientHello 带 hybrid post-quantum key share 时是 1519 字节
（`record_length=1514`）。dpkt 在记录不完整时抛 `NeedData`，
`analyze_protocol()` 直接返回 `('UNKNOWN', '')`，SNI 丢失 → `client.host` 为空
→ `HelperProxy.do_forward` 退回用本机（被污染的）IP 交给远端 → 远端 RST。

实测对比（本机，真 ClientHello）：`analyze_protocol(data[:1400])` →
`('UNKNOWN', '')`；`analyze_protocol(data)` → `('HTTPS', 'www.google.com')`。

修复：新增 `recv_tls_record(client)`，按 TLS record 头里的长度把首条记录读完整
（上限 65536，`socket.timeout`/`OSError` 时用已读到的部分继续分析），
`peek_data()` 在首次 `recv` 之后调用它。修复后连续两轮
`probe_tunnel.py` 4/4 全通（`www.google.com` 204、`api.ipify.org` 200、
`example.com` 200、`baidu` 200）。

另一个必需的修复是 `FIRST_BYTE_TIMEOUT = 20`（原为 `5 + failed_times * 2`）：
隧道内首字节耗时 2–3 秒，5 秒窗口在冷启动时不够。

## 订阅导入（添加订阅）

「添加代理」旁边新增「添加订阅」按钮，粘一个订阅链接就能一次导入整批节点。

- 解析层 `fqsocks/subscription.py`：先按 Clash YAML 解（`proxies:` 列表），
  不行再按分享链接解（`vless://` / `hysteria2://` / `hy2://` / `ss://`），
  两种都不行时整体 base64 解一次再重试——这三步覆盖了市面上绝大多数订阅
  服务端。支持的类型：VLESS（含 reality / ws / grpc / xhttp 全部选项）、
  Hysteria2、Shadowsocks、HTTP；vmess、trojan、wireguard 会作为「不支持的
  类型」汇总到 `problems` 里，不影响同批其它节点导入。
- 去重按「除 name 外所有字段」比对：同一端点出现两次（常见于带倍率后缀的
  镜像节点）只保留一个。订阅里混着的「剩余流量 / 套餐到期」这类信息条目会被
  识别出来并让位给真实节点名，不会变成名为「剩余流量：98.6GB」的假节点。
- 存储：每个导入的节点在 `private_servers` 里带 `subscription_id`，订阅本身在
  `config['subscriptions']` 里记 `{url, proxy_ids, imported_at}`。刷新时先
  pop 掉这批 `proxy_ids` 再写入新的，所以订阅里删掉的节点会真的从代理列表
  消失，而不是越刷越多。
- 四个 handler（`fqsocks/pages/upstream.py`）：`POST subscriptions/add`、
  `POST subscriptions/refresh`、`POST subscriptions/delete`、
  `GET subscriptions`。失败一律返回中文错误文本（`订阅地址必填` /
  `订阅地址必须以 http:// 或 https:// 开头` / `下载失败：...` /
  `没有可导入的节点：...`），且失败时**不写入任何节点**——先解析成功、再一次性
  `update_config` 提交，避免半成品状态。
- 抓取走 `proxy_client.http_get_direct()`（直连），失败才回落到
  `http_get_via_proxy()`。理由：订阅服务器通常在国内可直连，走代理要多付
  一次 2–3 秒的隧道成本；而如果直连被墙，用户本来就开着代理，回落也能成。
- 前端 `templates/home.html`：导航和代理列表区各一个入口，共用
  `#subscription-dialog` 弹窗；弹窗里既有「粘贴新链接」也有「刷新全部订阅」
  勾选框，下方列出已有订阅（URL + 节点数 + 删除按钮）。导入过程中会显示
  「正在导入，请稍候…」并禁用按钮，避免二十秒的下载期看起来像卡死。
- 测试：`fqsocks_tests/test_subscription.py` 覆盖 Clash 去重、reality/ws/http
  字段映射、分享链接（含 base64 userinfo 与 trojan 报错）、整体 base64 包裹、
  四类垃圾输入、以及 handler 层的导入/列表/刷新收缩/删除/四种错误文本/失败
  不落地。设备上另跑 `probe_sub.py` 确认同一套代码在 Android 运行时结果一致
  （`parsed types: ['Hysteria2','VLESS','HTTP','Shadowsocks']`、
  `problems: ['WG: unsupported type wireguard']`、`servers: 4`、`subs: 1`）。

## 已知限制

- 20 个节点里只有 4 个 Cloudflare WS 节点在本网络可用；其余 16 个域名
  （`us.hwangliam.top` / `sg.hwangliam.top` / `hk.hwangliam.work`）只有 AAAA
  记录，而设备和宿主机都没有全局 IPv6，属于网络环境限制而非代码问题。
- `fqdns` 对上述 IPv6-only 域名报 `no upstream can resolve`，属预期。
- `fqlan` 的 `ip route` 在非 root 下退出码 1，已有 fallback。
- 探针脚本需带 `SSL_CERT_FILE=/data/data/fq.router2/python/etc/tls/cert.pem`
  才能校验 TLS 证书（Go helper 由 `ProxyHelper.helper_env()` 自动设置）。
- VPN 模式下 `/notice/ip` 的**首次**查询仍要几十秒（helper 出站 dial 经
  `protect()` 变慢 + 多数候选是死节点）。面板已改为后台查询 + 轮询，用户不再等待，
  但出口 IP 会在打开首页后约 10–30 秒才显示出来。
- 冷启动首个后台刷新有一定概率撞上 `no proxy available`（helper 端口尚未 bind），
  届时面板要等到下一次轮询触发新刷新才有数据；30 秒 TTL 内的缓存命中不受影响。
- 设备锁屏且需要密码时 `am start` 会静默失败。`am force-stop` 之后必须
  `input keyevent KEYCODE_WAKEUP` 并**人工解锁**，否则装完 APK 也启动不了。
