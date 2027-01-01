# Pumice-P2P

UDP 打洞 + QUIC 隧道。让两台处在不同 NAT 后面的机器，在不改路由器、不租公网服务器的前提下，  
把一条 TCP 连接接起来。为 Minecraft 局域网联机而写，但只依赖 BCL，可嵌进任何 .NET 程序。

> 名字取自浮石：轻、多孔、能浮起来 —— 和打洞一样，靠的全是缝。

## 能力

| 组件                      | 作用                                                          |
| ----------------------- | ----------------------------------------------------------- |
| `StunClient`            | STUN 绑定请求与响应解析，多服务器轮询，取回自己做 NAT 后的公网映射地址                    |
| `NatProbe`              | 用两台 STUN 服务器对比，判定 NAT 映射行为（端点无关 / 地址相关 / 端口相关），给出「能不能打通」的判断 |
| `P2PCandidateCollector` | 收集候选地址：内网 IPv4、公网 IPv6、UPnP 映射、STUN 公网映射，按可达性排序             |
| `UdpPuncher`            | 双向并发打洞，周期性发签名探测包，看到对端即固化地址                                  |
| `P2POffer`              | 握手码：把候选地址 + 临时公钥 + nonce 编成一段可复制/可扫码的短字符串                   |
| `P2PIdentity`           | X25519 临时身份、HKDF 会话密钥派生、HMAC 挑战应答（防中间人拿公钥冒充）                |
| `P2PTunnel`             | QUIC 隧道：本地开一个 TCP 代理口，把连接复用进一条 QUIC 连接，对端再拆成到目标端口的连接        |
| `LanDiscovery`          | 局域网零配置发现：mDNS 广播公钥与 nonce，同网段内自动找到对端                        |
| `AutoLinker`            | 把发现结果直接接成隧道：派生密钥、按双方能力协商角色、建连                                |
| `PumiceServiceRegistry` | RLRS 生态级多服务表：按服务名路由本机端口，支持 owner 归属、按次数据面 TTL 与 `0x5003` 拒绝 |
| `Pumice.Daemon`         | `pumice-daemon` 守护进程：loopback 控制面、服务表注册、握手码与链路管理（只传字节流）         |

## 连接流程

```
房主                                     加入者
  │ 收集候选 + 生成密钥                       │
  ├── 握手码（offer）──────── 微信/QQ ──────▶│ 解出候选与公钥
  │                                          │ 收集候选 + 生成密钥
  │◀───────── 握手码（answer）───────────────┤
  ├── 双方同时向对方候选地址打洞 ────────────┤
  │                                          │
  └──────── QUIC 握手 + HMAC 挑战应答 ───────┘
                    │
        本地回环 TCP 代理 ◀─▶ QUIC ◀─▶ 对端目标端口
```

双方各自生成一条握手码互换即可，不需要服务器参与，也不需要账号。

## 用法

```csharp
// 1. 生成临时身份
using var identity = P2PIdentity.TryCreate()
    ?? throw new InvalidOperationException(P2PIdentity.UnsupportedReason);

// 2. 收集自己的候选地址（内网 / IPv6 / UPnP / STUN）
var candidates = await P2PCandidateCollector.CollectAsync(localPort: 47810);

// 3. 打包成握手码交给对方
var offer = new P2POffer
{
    Kind = P2POfferKind.Offer,
    ExpiresAt = DateTimeOffset.UtcNow.Add(P2POffer.Ttl).ToUnixTimeSeconds(),
    Nonce = P2PIdentity.NewNonce(),
    PublicKey = identity.PublicKey,
    Candidates = candidates.Candidates.Select(c => c.Uri).ToList(),
    DeviceName = Environment.MachineName,
    TargetPort = 25565
};
string code = offer.Encode();        // 形如 CHERT2:.....

// 4. 收到对方握手码后解析
if (!P2POffer.TryDecode(peerCode, out var peer, out var error))
    throw new InvalidOperationException(error);

// 5. 打洞
using var puncher = new UdpPuncher();
puncher.Start(localPort: 47810,
              remoteCandidates: peer.Candidates.Select(P2PCandidate.TryParse).OfType<IPEndPoint>().ToList(),
              nonce: peer.Nonce,
              myPublicKey: identity.PublicKey);

// 6. 建隧道；房主监听，加入者连接
var secret = identity.DeriveSessionSecret(peer.PublicKey, peer.Nonce, myNonce);
using var tunnel = new P2PTunnel(secret);
await tunnel.StartHostAsync(localUdpPort: 47810, targetPort: 25565);   // 房主
int proxyPort = await tunnel.ConnectAsync(47810, peerEndPoint, preferredProxyPort: 25565);  // 加入者
// 之后把游戏客户端连到 127.0.0.1:proxyPort
```

## 一个隧道承载多个服务（中枢）

中枢要同时服务多个软件时，不必为每个软件开一条隧道：房主注册一张服务表，
加入者按名字各挂一个本地代理端口，同一条 QUIC 连接按流分流。

```csharp
// 房主：服务名 → 本机端口。没有声明服务的流走 targetPort
await host.StartHostAsync(localUdpPort: 47810, targetPort: 25565, services: new Dictionary<string, int>
{
    ["mc"]     = 25565,
    ["brain"]  = 8920,
    ["chert"]  = 8921
});

// 加入者：连一次，再按需挂多个本地代理端口
int def       = await join.ConnectAsync(47810, peerEndPoint, preferredProxyPort: 25565); // 默认服务
int brainPort = join.AddServiceProxy("brain");   // 连 127.0.0.1:brainPort 即到对方的 brain
int chertPort = join.AddServiceProxy("chert");   // 同上，各自独立的一个本地端口
```

路由信息放在每条流的首字节，不占 ALPN、不加握手往返：

| 首字节 | 含义 |
|---|---|
| `1`（`ChanData`） | 默认服务，交给房主的 `targetPort` |
| `2`（`ChanPing`） | 心跳，房主就地回一句 `Pong` |
| `3`（`ChanRoute`） | 具名服务，后跟 1 字节长度 + UTF-8 名称 |

老版本对端只会发 `1` / `2`，因此这条扩展不破坏互通。房主没注册服务表、
或对端请求了未登记的名字时，该流会被中止（中止码 `0x5003`），
**不会悄悄回退到默认端口** —— 否则一个写错的服务名会连到完全不相干的后端。

一个隧道实例可以接多台设备（`AcceptLoopAsync` 是循环，每条连接独立服务、独立判超时），
所以「一台机器当中枢、多个客户端接入」不需要开多个实例。

## 对接 RLRS-Protocol（服务表与能力位）

Pumice 只做字节流搬运，不解析控制面语义。`RLRS-Protocol` v1.0（`SPEC.md` §3.2 / §3.3 / §3.6）
在 Pumice 这一层只约定三件事，对应实现在 `Pumice.P2P.Protocol.RlrsServiceRoutes`：

| 约定 | 值 | 说明 |
|---|---|---|
| Brain 汇流服务 | `rlrs` | 固定名 |
| 成员控制面服务 | `rlrs.<slug>`（= `app_id`） | 14 项固定清单见 `RlrsServiceRoutes.RegisteredApps`，表外名字（如 `rlrs.cobalt`）`ForApp` 直接拒绝 |
| 文件流转数据面 | `xfer.<transfer_id>` | 按次创建，UUID 统一小写 `D` 格式 |
| 服务名上限 | **255 字节 UTF-8** | `P2PTunnel.MaxServiceNameBytes`，与 1 字节长度前缀一致（原为 128） |
| 未登记服务中止码 | `0x5003` | `P2PTunnel.AbortRouteNotFound` → 协议侧 `E_ROUTE_NOT_FOUND`，不得静默回退默认端口 |

数据面服务 `xfer.<transfer_id>` 是每次传输现开的，不可能启动时全写进静态服务表，所以
`StartHostAsync` / `AutoLinkOptions` 增加了一个解析回调：静态表查不到时再问它。

```csharp
// 房主：控制面走静态表，数据面走回调（回调可随时变化，按 name 现查现给）
await host.StartHostAsync(localUdpPort: 47810, targetPort: 25565,
    services: new Dictionary<string, int> { ["rlrs"] = 8920, ["rlrs.chert"] = 8921 },
    resolveService: name =>
        RlrsServiceRoutes.TryParseTransferService(name, out var id) && activeTransfers.TryGetValue(id, out var port)
            ? port : null);

// 加入者：控制面代理 + 按次数据面代理
int brainPort   = join.AddServiceProxy(RlrsServiceRoutes.ConvergenceService);     // "rlrs"
int chertPort   = join.AddServiceProxy(RlrsServiceRoutes.ForApp("rlrs.chert"));   // "rlrs.chert"
int xferPort    = join.AddServiceProxy(RlrsServiceRoutes.ForTransfer(transferId)); // "xfer.<uuid>"
```

**链路能力位**：协议发现广播的 `link: { can_initiate_quic, can_host_quic }` 取自
`PlatformSupport.QuicLink`（`CanInitiateQuic = QuicConnectSupported`、`CanHostQuic = QuicListenSupported`），
调度器据此决定由哪一端发起 QUIC；Android 上为 `(false, true)`，两端都为 `false` 时无法建链（本库不提供中继，需由具备发起能力的一端接入）。

**边界**：WebSocket + JSON 控制面（`/rlrs`）、`_rlrs._udp.local` + UDP 47624 能力广播、
`auth.challenge/verify` 与 Lithic 令牌、`file.*` 状态机都属于 RLRS-Protocol 层，不在 Pumice 内实现 ——
Pumice 只保证这些流能被正确按名字送到对应端口，以及未登记名字以 `0x5003` 明确拒绝。

## Pumice 守护进程（产品化，v0.3.0）

从类库升级为常驻服务：`src/Pumice.Daemon` 输出 `pumice-daemon`（`net10.0` 跨平台），
只监听 `127.0.0.1` 的本地控制面，让生态成员统一注册服务与建立链路，而不必各自实现握手码与服务表。
核心类库 `Pumice.P2P` 仍零第三方依赖（只用 BCL）；守护进程为可选 Lithic 令牌验签引用
`Lithic.Client 0.2.0`（Ed25519 / `BouncyCastle.Cryptography`）与 `Rlrs.Protocol 1.0.1`，随仓
`third_party/nuget` 提供未发布包，见仓根 `NuGet.config`。

```bash
dotnet run --project src/Pumice.Daemon -- daemon --port 47626 --udp-port 47810
pumice-daemon status
pumice-daemon register rlrs.basalt 8925 --owner basalt.exe
pumice-daemon register xfer.3a7b1e04-1f2c-4d5e-8a9b-0c1d2e3f4a5b 9010 --ttl-seconds 600
pumice-daemon offer --label "我的电脑"
pumice-daemon link --code "CHERT2:..."
pumice-daemon proxy <link-id> rlrs.basalt      # 加入者侧挂具名服务代理，连本地返回端口直达对方 rlrs.basalt
pumice-daemon selftest
```

| 路由 | 作用 |
|---|---|
| `GET /v1/status` | 版本、协议版本、`reconnect` 策略、`link.can_initiate_quic / can_host_quic`、`auth`（令牌门模式与签发者信息）、服务表、链路列表（含 `reconnect.state`） |
| `GET /v1/services`、`POST /v1/services`、`DELETE /v1/services/{name}` | 生态服务表查询/注册/注销 |
| `GET /v1/peers` | 局域网 mDNS 发现列表（指纹、能力位、候选地址） |
| `POST /v1/offer`、`POST /v1/answer` | 生成/解析 `CHERT2:` 握手码（跨网段人工分发，不做 rendezvous/中继） |
| `POST /v1/links`、`DELETE /v1/links/{id}` | 按握手码或发现指纹建链/断开，自动挂接当前服务表 |
| `POST /v1/links/{id}/retry` | 唤醒退避中的重连，或重启已达重试上限的链路（`pumice-daemon retry <link-id>`） |
| `POST /v1/links/{id}/proxy` | 加入者侧按服务名挂具名代理 `{service, preferred_proxy_port}` → `{proxy_port}`；供 `rlrs.<app_id>` / `xfer.<uuid>` 接入 Protocol（`pumice-daemon proxy <link-id> <service>`） |
| `POST /v1/shutdown` | 优雅退出 |

**服务表契约（`PumiceServiceRegistry`）**：
- 名称严格限定为 `rlrs`（Brain 汇流）、`rlrs.<slug>`（14 项注册表内，见 `RlrsServiceRoutes.IsAppService`）、
  `xfer.<uuid>`（文件流转数据面按次服务，缺省 TTL 10 分钟）；表外名字拒绝并返回 `E_ROUTE_NOT_FOUND`。
- `owner` 保护：带 owner 注册的服务只能由同一 owner 更新或注销，否则 `E_FORBIDDEN`（HTTP 403）。
- `LiveView` 是实时 `IReadOnlyDictionary<string,int>` 视图，直接喂给 `AutoLinkOptions.Services`：
  每条具名流到达时才查表，在线注册/注销与断线重连后自动重挂当前服务；`ResolveService` 回调负责
  按次数据面服务；未登记服务仍由 `P2PTunnel` 以 `0x5003` 明确中止。`BuildStaticSnapshot()` 保留给
  需要固定快照的调用方。
- `status` 的 `identity_fingerprint` 按 32 字节公钥 `u` 计算（与 `LanDiscovery` 一致），
  握手码内的 `fingerprint` 按 64 字节 `u‖y` 计算（与 `P2POffer.Encode/TryDecode` 一致）。

**断线自动重连与断线重挂（v0.2.1）**：
- 加入者收到 `LinkLost` 后自动退避重连（默认 1s→30s 指数退避、无限次；可设 `--no-auto-reconnect`、
  `--reconnect-base-ms`、`--reconnect-max-ms`、`--max-reconnect-attempts`、`--connect-timeout-ms`），
  优先复用上次成功的对端地址并保留原本地代理端口，客户端无需改地址。
- 房主侧 QUIC 监听不拆建：断线只关掉那条连接，服务表是 `LiveView`，断线期间新增的服务立即生效，
  同时不会误伤中枢上其它已连接设备；加入者回连后自动接上当前服务表。
- 类库层 `P2PTunnel` 仍以 `LinkLost` 把重连决定权交给调用方；新增 `ConnectTimeout`（默认 5s），
  避免单个失效候选地址无限挂住；`WaitForCleanupAsync()` 供后台服务在重绑端口前等待异步收尾。
- `/v1/status` 与 `/v1/links` 暴露 `reconnect.state`（`connected / reconnecting / failed`）、`attempts`、
  `last_error`、`last_reconnected_at`，可用 `pumice-daemon retry <link-id>` 立即唤醒重试。

**具名服务代理与重挂（v0.2.2）**：加入者通过 `POST /v1/links/{id}/proxy` 为 `rlrs.<app_id>` 或
`xfer.<uuid>` 挂本地 TCP 代理端口，`/v1/links` 的 `service_proxies` 列出 `{service, proxy_port}`；
同名重复调用幂等返回同一端口。断线自动重连后按原端口逐一重挂，Protocol 客户端无需改连接地址；
这条通道让 `Rlrs.Protocol` SDK 能经守护进程与 QUIC 隧道跑通真实双端生态调用（见
`RLRS-Protocol/dotnet/tools/RlrsE2E`）。

**可选 Lithic 令牌门（v0.3.0）**：给守护进程传 `--lithic-issuer ed25519:<base64url>`
（Lithic 的令牌签发公钥，即其界面展示的 PublicDigest）后，控制面的写操作（`POST`/`DELETE`：
服务注册/注销、生成握手码、建链、挂代理、关机）必须带 `Authorization: Bearer <token>`，
由 `Lithic.Client` 的 `LithicTokenAuthority.ForVerifier` 离线做 Ed25519 验签（签名、有效期、
`app_id` 登记，可选 `--lithic-allowed-apps rlrs.chert,rlrs.basalt` 调用方白名单）。
缺令牌或格式错返回 401 `E_AUTH_REQUIRED`，令牌无效/过期/签发者不符返回 401 `E_AUTH_FAILED`，
白名单外返回 403 `E_FORBIDDEN`。`GET` 读操作保持开放；`/v1/status` 的 `auth` 字段暴露
`{mode: "lithic", require_token, issuer_public_digest, issuer_fingerprint, allowed_apps}`，
未启用时为 `{mode: "loopback-open", require_token: false}`。CLI 侧用 `--token <t>` 或
`--token-file <path>` 携带令牌。令牌门只验证调用方身份令牌本身，不解析业务信封/action/权限。

```bash
pumice-daemon daemon --lithic-issuer "ed25519:..." --lithic-allowed-apps rlrs.chert
pumice-daemon register rlrs.chert 8930 --token "$TOKEN"
pumice-daemon shutdown --token-file token.txt
```

**仍未落地（P0 剩余项）**：Windows/macOS 图形托盘、Rust/TS/Kotlin 跨语言 SDK、
`0.1.0` 发布到 nuget.org、Android 加入者方案（dotnet/runtime#115450）；
Agate 侧调用 `LithicProtocolClient`（Git 凭据 / `lithic.signChallenge`）仍待接入。
守护进程本身**不解析 RLRS-Protocol 的 JSON-RPC 信封、action 或权限**，这些由生态应用层承担；
Lithic 令牌门只对调用方令牌做 Ed25519 验签。

## 连接状态与故障处理

隧道是长连接，界面需要如实反映「在等」「连上了」「断了」三种状态。这三个信号都在 `P2PTunnel` /
`AutoLink` 上：

```csharp
// 房主：StartHostAsync 返回时只是「在监听」，链路还不存在。
// 只有这条事件触发，才代表对方通过了身份验证、真的可用。
host.PeerConnected += address => Console.WriteLine($"设备已接入：{address}");
Console.WriteLine(host.PeerCount);      // 当前接入几台；中枢接多设备时按它显示

// 两条链路都可能断：心跳连续 3 次没回音，或房主侧 60 秒没收到任何数据
host.LinkLost += reason => Console.WriteLine($"断开：{reason}");

// 只是某个服务的本地代理端口坏了，整条链路仍然正常
join.ProxyStopped += (service, reason) =>
    Console.WriteLine($"{(service.Length == 0 ? "默认服务" : service)} 不可用：{reason}");
```

几个刻意的行为：

| 行为 | 为什么 |
|---|---|
| `LinkLost` 触发时会**真的关掉那条连接** | 只报不关的话，连接会一直占着资源；用户重连后新旧两条并存，从外面看都像「已连接」 |
| 握手有 10 秒时限（`HandshakeTimeout`，可调） | 房主是被连入的一方，扫描器能连上来却一句话不说。没有时限，每条这种连接会永久占一条流和一个 Task |
| 监听连续失败 5 次就停手并报 `LinkLost`，中间带退避 | 否则监听器永久失效时会 100% CPU 空转，而且表面上一切正常 |
| 代理端口 accept 失败时先关端口再报 `ProxyStopped` | 端口留着监听却没人接，客户端会一直挂着，最像「对端没开服务」 |
| 客户端只关写端（半关闭）时，反方向仍能继续传完 | `CopyToAsync` 不会替你把「读完了」传出去，必须补 `CompleteWrites` / `shutdown(Send)`，否则对端永远等不到结束 |
| `Stop()` 不在调用线程上等网络收尾 | 从 UI 线程调时原先会卡近 0.6 秒；而且等待超时后对象还会泄漏 |

## 局域网零配置发现

同一网段内不需要任何配置，也不需要人工传握手码：

```csharp
await using var discovery = LanDiscovery.Start(new LanDiscoveryOptions
{
    Identity = identity,
    Port = 47810,                 // 必须与打洞 / 隧道端口一致，对端据此推导候选地址
    DeviceName = "书房的电脑",
    AppVersion = "2.7.0"
});

// 发现即建连：角色由双方能力协商，不假定「谁主动谁就是加入者」
foreach (var peer in discovery.Peers)
{
    using var link = await AutoLinker.EstablishAsync(identity, peer, discovery.MyNonce, new AutoLinkOptions
    {
        LocalPort = 47810,
        TargetPort = 25565,
        Services = new Dictionary<string, int> { ["mc"] = 25565, ["brain"] = 8920 }
    });

    if (!link.IsHost)
    {
        // link.ProxyPort 就是本机可用的代理端口，连它即等于连对端
    }
}
```

底层用 mDNS（服务名 `_pumice-p2p._udp.local`），只用到 PTR / SRV / TXT 三类记录，
既不自带 mDNS 服务、也不引入任何 NuGet 依赖。

**身份与密钥**：公钥与 nonce 通过 TXT 记录广播，拿到 `DiscoveredPeer` 就能直接派生会话密钥。
`salt = offerNonce ‖ answerNonce` 是顺序敏感的，双方按**公钥 `u` 的字节序**统一顺序 ——
与谁先发起、谁当房主都无关，因此自动发现与人工贴码算出的密钥完全一致
（`DiscoveryHandshakeTests` 专门钉住这一点，否则会出现「扫码能连、自动发现连不上」）。

**角色协商**（`AutoLinker.DecideRole`）：能发起连接的一方去连，不能发起的一方监听；
两端都能发起时按公钥序决定。这条规则保证含 Android 的链路一定能建立 ——
Android 永远是被安排监听的那一侧，正好是它唯一可用的方向。

**平台注意事项**

- **Android**：组播需要 `WifiManager.MulticastLock`，否则 WiFi 驱动会把组播包滤掉。
  库不引用 Android API，宿主通过 `LanDiscovery.MulticastLockFactory` 注入。
- **5353 被占用**：系统 mDNS 服务（Windows DNS Client、macOS mDNSResponder）常占着它。
  允许复用时照常工作；不允许时自动降级为「只能发现别人、别人发现不了本机」
  （查询改带 QU 位请对方单播回应），而不是直接失败。
- **Android 17 起**还需本地网络权限，否则组播直接不可用。

**跨网段由用户自行分发握手码**：发现只在同一广播域内有效。手机在移动网络、
或公司与家里跨网时，没有公网 rendezvous —— 跨网段不设 rendezvous/中继（已定，
不做），由用户自行把房主握手码（`P2POffer` / `CHERT2:`）通过聊天软件、复制粘贴
或二维码交给对方，双方互换后直接打洞。打洞失败即如实报错，不做中继兜底。

## 线协议

| 项         | 值                                               | 说明                          |
| --------- | ----------------------------------------------- | --------------------------- |
| 握手码前缀     | `CHERT2:`                                       | 沿用自原项目，改了会与旧客户端互不识别         |
| 握手码编码     | tag-length-value → Deflate → Base64URL + 6 位检错码 | 3 个候选地址时约 150–230 字符，可塞进二维码 |
| 打洞包魔数     | `CHP1`                                          | 首包带 nonce 与公钥哈希，便于对端确认身份    |
| QUIC ALPN | `chert-p2p`                                     | 同上，属线协议标识                   |
| 密钥派生上下文   | `chert-p2p` / `chert-p2p-auth`                  | HKDF info 与 HMAC 标签         |

这些字符串是**线协议的一部分**，不是品牌残留：改动其中任何一个，都会让新旧版本无法互通。  
若要另立协议，请整体换名并提升 `P2POffer.CurrentVersion`。

## 平台支持

运行时要求 **.NET 10**。`System.Net.Quic` 随运行时提供，本库没有任何 NuGet 依赖。
各平台的能力差异不在代码里分叉，而是由 `PlatformSupport` 在运行期探测：

| 能力 | Windows 10 1809+ / 11 | Linux | macOS | Android |
|---|---|---|---|---|
| STUN 探测、NAT 行为识别 | ✅ | ✅ | ✅ | ✅ |
| 候选收集（内网 / IPv6 / UPnP / STUN） | ✅ | ✅ | ✅ | ⚠️ 组播需 `MulticastLock`，且 Android 17 起需本地网络权限 |
| UDP 打洞 | ✅ | ✅ | ✅ | ✅ |
| 握手码编解码、X25519 身份 | ✅ | ✅ | ✅ | ✅ 内置纯托管实现 |
| QUIC 隧道（`P2PTunnel`） | ✅ 运行时自带 MsQuic | ⚠️ 需 `libmsquic` | ❌ .NET 无 macOS 后端 | ⚠️ **只能当房主**：把 `libmsquic.so` 打进 APK 后可监听、可被连入；不能当加入者，见下 |

### Android：能当房主，不能当加入者（已真机验证）

Android 15 / arm64 / .NET 10.0.16 实测结论，不是推测：

- `libmsquic.so` 放进 `lib/<abi>/` 后 .NET 能自动探测到，`QuicListener.IsSupported` 为 true；
- `QuicListener` 能正常监听，**桌面客户端可以连入并完成 TLS 1.3 握手与双向收发**（实测 echo 往返 357 ms）；
- 但 `QuicConnection.ConnectAsync` 必然失败 —— 握手时校验对端证书走
  `System.Net.Security.CertificateValidation.BuildChainAndVerifyProperties` →
  `Interop.Crypto` → `DllNotFoundException: libSystem.Security.Cryptography.Native.OpenSsl`，
  因为 Android 的加密实现是另一套 JNI shim（`...Native.Android`），而这条代码路径无视了它。
  这是 dotnet/runtime[#115450](https://github.com/dotnet/runtime/issues/115450)，报告时无 workaround。
- 顺带排除的假设：`QuicListener.IsSupported` 返回 true **不代表能用**（它只说明 MsQuic 加载成功）；
  换成 `ServerCertificateContext` 传证书也绕不过；而 `SslStream`（TCP + TLS 1.3）在 Android 上完全正常，
  所以问题精确地局限在 `System.Net.Quic` 的发起方向。

因此 `PlatformSupport` 区分两个方向：

```csharp
PlatformSupport.QuicListenSupported    // Android: true   —— 能当房主
PlatformSupport.QuicConnectSupported   // Android: false  —— 不能当加入者
PlatformSupport.QuicSupported          // 两者都满足；Android 上为 false
```

`P2PTunnel.IsSupported` 取监听方向（Android 上为 true），`P2PTunnel.CanConnect` 取发起方向（Android 上为 false）。

X25519 全部走库内置的纯托管实现（`Curve25519`），不再依赖系统加密库 ——
这样 Android 上「ECDiffieHellman 没有 Montgomery 曲线」就不再是问题。
公钥固定 64 字节 `(u‖y)`，与历史版本一致；只给 32 字节 `u` 也接受。

⚠️ 项的处理办法写在 `PlatformSupport.QuicUnavailableReason` / `X25519UnavailableReason` 里，
按平台给出可操作的指令，而不是一句「需要 Windows 11」。调用方在动手前先查：

```csharp
if (!PlatformSupport.QuicListenSupported)
{
    // 连房主都当不了：隧道完全用不了，但候选收集 / 打洞 / 握手码仍可继续
    Console.WriteLine(PlatformSupport.Summary);
    Console.WriteLine(PlatformSupport.QuicUnavailableReason);
    return;
}

if (!PlatformSupport.QuicConnectSupported)
{
    // 能当房主、不能当加入者（Android 就是这种）—— 用户想「加入别人的房间」时先如实说明
    Console.WriteLine(PlatformSupport.QuicConnectUnavailableReason);
}
```

**拓扑上的直接后果**：任何含 Android 的连接，都必须由非 Android 那一端发起。
也就是说不能假定「谁先主动谁就是加入者」，而应在信令阶段交换
`PlatformSupport.QuicConnectSupported`，由有能力的一端去连、受限的一端监听。
两端都是 Android 时无解，需等上游修复或改由具备发起能力的一端接入（本库不提供中继）。

Linux 装 `libmsquic`：

```bash
sudo apt install libmsquic      # Debian / Ubuntu
sudo dnf install libmsquic      # RHEL / Fedora
```

无论哪个平台，都需要能向外发 UDP。对称 NAT 下打洞成功率显著下降，
`NatProbeResult.LikelyPunchable` 可以在生成握手码之前就判断出来。

## 构建与测试

```bash
dotnet build Pumice.P2P.slnx -c Release
dotnet test  Pumice.P2P.slnx
```

CI 在 Windows / Ubuntu / macOS 三平台跑同一套用例（`.github/workflows/ci.yml`）。  
平台能力缺失时，相关用例内部先查 `PlatformSupport` 再决定跳过，不会把流水线判红。

单测共 147 项（类库 118 + 守护进程 29），覆盖握手码编解码与篡改检测、身份派生与挑战应答、
STUN 报文构造与解析、打洞包构造、生态服务表与 owner/TTL 路由、loopback 控制面 HTTP 契约、
断线自动重连与具名服务代理重挂、Lithic Ed25519 令牌门（缺令牌/篡改/过期/异签发者/白名单/格式错）。
`pumice-daemon selftest` 另提供 17 项免双机端到端自检。真正跨 NAT 的连通性只能双机实测。

## 发布为 NuGet 包

```bash
dotnet pack src/Pumice.P2P/Pumice.P2P.csproj -c Release -o artifacts
```

首版包版本 `0.1.0` 对应类库实现 v0.2.2（含 RLRS-Protocol 服务路由、自动重连与具名服务代理）；
守护进程 v0.3.0 新增可选 Lithic 令牌门，依赖 `Lithic.Client 0.2.0`（随仓 `third_party/nuget` 本地源）。
两者均尚未发布到 nuget.org。


## 与 Chert 启动器的关系

本库从 Chert 启动器（WPF 版）的 `src/Chert.Core/Lan/P2P/` 抽离，行为等价，命名空间由  
`Chert.Core.Lan.P2P` 改为 `Pumice.P2P`。Chert 以并列目录的 `ProjectReference` 引用本仓库，  
只有一份实现。局域网发现、邀请码、存档分享等 Minecraft 联机业务仍留在 Chert，不在本库范围内。

## 已知限制

- 打洞不保证成功：对称 NAT、企业防火墙、部分运营商 CGNAT 下需要中继，本库不提供中继
- 握手码 10 分钟过期，属有意设计（缩短旧码可用窗口）
- 隧道会关掉 QUIC 空闲超时以外的保活判定，长时间静默后可能需要重连
- 房主侧不会「等不到对方就放弃」：`StartHostAsync` / `AutoLinker.EstablishAsync`（Host 角色）
  返回时链路还没建立，要由调用方按自己的策略决定等多久（用 `PeerConnected` 计时即可）
- 跨网段只能人工互换握手码（用户自行分发）：局域网发现只在同一广播域内有效，本库不做 rendezvous/中继
- `Stop()` 不等待网络收尾就返回（为了不卡调用线程），因此**紧接着用同一个 UDP 端口重新起监听
  可能撞上「端口被占用」**。要立刻重连的场合，`Stop()` 与 `StartHostAsync` 之间留约 300 毫秒
