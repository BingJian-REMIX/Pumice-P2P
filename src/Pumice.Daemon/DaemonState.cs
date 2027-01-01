using System.Collections.Concurrent;
using System.Net;
using Pumice.P2P;
using Pumice.P2P.Discovery;
using Pumice.P2P.Protocol;

namespace Pumice.Daemon;

/// <summary>断线自动重连策略。只属于守护进程，类库仍以 <c>LinkLost</c> 把决定权交给调用方。</summary>
public sealed record ReconnectPolicy(
    bool Enabled = true,
    TimeSpan? BaseDelay = null,
    TimeSpan? MaxDelay = null,
    int MaxAttempts = 0,
    TimeSpan? ConnectTimeout = null)
{
    public static readonly TimeSpan DefaultBaseDelay = TimeSpan.FromSeconds(1);
    public static readonly TimeSpan DefaultMaxDelay = TimeSpan.FromSeconds(30);

    public TimeSpan EffectiveConnectTimeout => ConnectTimeout is { } c && c > TimeSpan.Zero
        ? c : P2PTunnel.DefaultConnectTimeout;

    public TimeSpan EffectiveBaseDelay => BaseDelay is { } b && b > TimeSpan.Zero ? b : DefaultBaseDelay;
    public TimeSpan EffectiveMaxDelay => MaxDelay is { } m && m > TimeSpan.Zero
        ? (m < EffectiveBaseDelay ? EffectiveBaseDelay : m)
        : DefaultMaxDelay;

    /// <summary>0 表示无限重试。</summary>
    public int EffectiveMaxAttempts => MaxAttempts < 0 ? 0 : MaxAttempts;
}

/// <summary>具名服务代理记录（重连后按 preferred_port 尽量复用原端口）。</summary>
internal sealed record ServiceProxyRecord(string Service, int PreferredPort, int ProxyPort);

/// <summary>一条 P2P 链路的运行时记录（含重连状态）。</summary>
public sealed record LinkRecord(string Id, string PeerFingerprint)
{
    public bool IsHost { get; internal set; }
    public int ProxyPort { get; internal set; }
    public DateTimeOffset LinkedAtUtc { get; internal set; }

    /// <summary>connected / reconnecting / failed。</summary>
    public string ReconnectState { get; internal set; } = "connected";
    public int ReconnectAttempts { get; internal set; }
    public DateTimeOffset? LastReconnectedAtUtc { get; internal set; }
    public string? LastReconnectError { get; internal set; }

    internal AutoLink Link { get; set; } = null!;
    internal IPEndPoint? LastEndpoint { get; set; }
    internal DiscoveredPeer Peer { get; set; } = null!;
    internal bool FromDiscovery { get; init; }

    /// <summary>加入者侧已挂的具名服务代理；断线重连后按保存的原端口重挂。</summary>
    internal List<ServiceProxyRecord> ServiceProxies { get; } = [];

    public object ToDto() => new
    {
        id = Id,
        is_host = IsHost,
        proxy_port = ProxyPort,
        peer_fingerprint = PeerFingerprint,
        peer_count = Link.PeerCount,
        service_proxies = ServiceProxies.Select(p => new { service = p.Service, proxy_port = p.ProxyPort }).ToArray(),
        linked_at = LinkedAtUtc.ToString("O"),
        reconnect = new
        {
            state = ReconnectState,
            attempts = ReconnectAttempts,
            last_reconnected_at = LastReconnectedAtUtc?.ToString("O"),
            last_error = LastReconnectError,
        },
    };
}

/// <summary>
/// 守护进程运行时状态：身份、生态级服务表、局域网发现、链路集合与断线自动重连。
/// <para>严格限于链路层——不解析 RLRS-Protocol 的 JSON-RPC 信封、action 或权限。</para>
/// </summary>
public sealed class DaemonState : IDisposable
{
    public const string Version = "0.3.0";
    public const string ProtocolVersion = RlrsServiceRoutes.ProtocolVersion;

    private readonly object _gate = new();
    private readonly Dictionary<string, LinkRecord> _links = new(StringComparer.Ordinal);
    private readonly Dictionary<string, LinkRuntime> _runtimes = new(StringComparer.Ordinal);
    private readonly Dictionary<string, P2POffer> _offers = new(StringComparer.Ordinal);
    private readonly CancellationTokenSource _cts = new();

    public DaemonState(int udpPort, int targetPort, bool startDiscovery = true, string? label = null,
                       ReconnectPolicy? reconnect = null)
    {
        UdpPort = udpPort;
        TargetPort = targetPort;
        Label = label ?? "Pumice Daemon";
        Reconnect = reconnect ?? new ReconnectPolicy();
        Identity = P2PIdentity.TryCreate()
            ?? throw new InvalidOperationException("X25519 身份不可用：" + P2PIdentity.UnsupportedReason);
        MyNonce = P2PIdentity.NewNonce();
        Services = new PumiceServiceRegistry();

        if (startDiscovery)
        {
            try
            {
                Discovery = LanDiscovery.Start(new LanDiscoveryOptions
                {
                    Identity = Identity,
                    Port = udpPort,
                    AppVersion = Version,
                    Label = Label,
                }, _cts.Token);
                Discovery.PeerFound += peer => Peers[peer.Fingerprint] = peer;
                Discovery.PeerLost += peer => Peers.TryRemove(peer.Fingerprint, out _);
            }
            catch
            {
                // 5353 不可用时 QUIC 隧道与握手码建链仍可用，发现不是关键路径
                Discovery = null;
            }
        }
    }

    public int UdpPort { get; }
    public int TargetPort { get; }
    public string Label { get; }
    public ReconnectPolicy Reconnect { get; }
    public P2PIdentity Identity { get; }
    public byte[] MyNonce { get; }
    public PumiceServiceRegistry Services { get; }
    public LanDiscovery? Discovery { get; }
    public ConcurrentDictionary<string, DiscoveredPeer> Peers { get; } = new(StringComparer.Ordinal);

    /// <summary>重连成功。</summary>
    public event Action<LinkRecord>? LinkReconnected;

    /// <summary>达到最大重试次数，链路进入 failed 状态（仅当策略设置了上限）。</summary>
    public event Action<LinkRecord, string>? LinkReconnectFailed;

    /// <summary>测试注入点：默认走 <see cref="AutoLinker.EstablishAsync"/>。</summary>
    internal Func<DiscoveredPeer, AutoLinkOptions, CancellationToken, Task<AutoLink>>? LinkFactory { get; set; }

    public IReadOnlyList<LinkRecord> Links
    {
        get { lock (_gate) return _links.Values.OrderBy(l => l.LinkedAtUtc).ToArray(); }
    }

    /// <summary>生成可人工分发的握手码（CHERT2:），不依赖 mDNS 或 rendezvous/中继。</summary>
    public async Task<P2POffer> CreateOfferAsync(
        string? label = null, int? targetPort = null, bool tryStun = false, bool tryUpnp = false)
    {
        var set = await P2PCandidateCollector.CollectAsync(
            UdpPort, tryStun: tryStun, tryUpnp: tryUpnp, ct: _cts.Token).ConfigureAwait(false);

        var offer = new P2POffer
        {
            Kind = P2POfferKind.Offer,
            ExpiresAt = DateTimeOffset.UtcNow.Add(P2POffer.Ttl).ToUnixTimeSeconds(),
            Nonce = MyNonce,
            PublicKey = Identity.PublicKey,
            Candidates = set.Candidates.Select(c => c.Uri).ToArray(),
            DeviceName = Environment.MachineName,
            AppVersion = Version,
            Label = label ?? Label,
            TargetPort = targetPort ?? TargetPort,
            // 握手码内的指纹按 64 字节公钥计算（与 P2POffer.Encode/TryDecode 一致）；
            // status 里的 identity_fingerprint 按 32 字节 u 计算（与 LanDiscovery 一致）。
            Fingerprint = P2POffer.ComputeFingerprint(Identity.PublicKey),
        };

        string code = offer.Encode();
        lock (_gate) _offers[code] = offer;
        return offer;
    }

    /// <summary>生成 answer 握手码：从对方 offer 派生候选并附带本端公钥/nonce。</summary>
    public async Task<P2POffer> CreateAnswerAsync(
        P2POffer peerOffer, string? label = null, bool tryStun = false, bool tryUpnp = false)
    {
        var set = await P2PCandidateCollector.CollectAsync(
            UdpPort, tryStun: tryStun, tryUpnp: tryUpnp, ct: _cts.Token).ConfigureAwait(false);

        var answer = new P2POffer
        {
            Kind = P2POfferKind.Answer,
            ExpiresAt = DateTimeOffset.UtcNow.Add(P2POffer.Ttl).ToUnixTimeSeconds(),
            Nonce = MyNonce,
            PublicKey = Identity.PublicKey,
            Candidates = set.Candidates.Select(c => c.Uri).ToArray(),
            DeviceName = Environment.MachineName,
            AppVersion = Version,
            Label = label ?? Label,
            Fingerprint = P2POffer.ComputeFingerprint(Identity.PublicKey),
        };
        return answer;
    }

    /// <summary>按握手码或局域网发现指纹建立一条隧道，并把生态服务表接到该链路上。</summary>
    public async Task<LinkRecord> LinkAsync(
        string? code = null, string? peerFingerprint = null, int preferredProxyPort = 0)
    {
        var (peer, fromDiscovery) = await ResolvePeerAsync(code, peerFingerprint).ConfigureAwait(false);
        var link = await EstablishAsync(peer, BuildOptions(preferredProxyPort, null), _cts.Token).ConfigureAwait(false);

        var record = new LinkRecord(Guid.NewGuid().ToString("D"), peer.Fingerprint)
        {
            IsHost = link.IsHost,
            ProxyPort = link.ProxyPort,
            LinkedAtUtc = DateTimeOffset.UtcNow,
            Link = link,
            LastEndpoint = link.RemoteEndPoint,
            Peer = peer,
            FromDiscovery = fromDiscovery,
        };
        link.LinkLost += reason => OnLinkLost(record, link, reason);

        lock (_gate) _links[record.Id] = record;
        return record;
    }

    /// <summary>
    /// 加入者侧：为链路挂一个具名服务代理（如 `rlrs.basalt` / `xfer.&lt;uuid&gt;`）。
    /// 代理记录随链路保存，断线自动重连后按原端口重挂，客户端无需改连接地址。
    /// </summary>
    public int AddServiceProxy(string linkId, string service, int preferredProxyPort = 0)
    {
        if (string.IsNullOrWhiteSpace(service))
            throw new ArgumentException("服务名不能为空", nameof(service));
        LinkRecord record;
        ServiceProxyRecord? existing;
        lock (_gate)
        {
            if (!_links.TryGetValue(linkId, out record!))
                throw new KeyNotFoundException($"链路 {linkId} 不存在");
            if (record.IsHost)
                throw new InvalidOperationException("具名服务代理只能在加入者侧链路创建；房主侧由服务表直接路由");
            existing = record.ServiceProxies.FirstOrDefault(p => string.Equals(p.Service, service, StringComparison.Ordinal));
        }
        if (existing is not null) return existing.ProxyPort;

        int port = record.Link.Tunnel.AddServiceProxy(service, preferredProxyPort);
        lock (_gate)
        {
            if (!_links.ContainsKey(linkId)) throw new KeyNotFoundException($"链路 {linkId} 不存在");
            existing = record.ServiceProxies.FirstOrDefault(p => string.Equals(p.Service, service, StringComparison.Ordinal));
            if (existing is not null) return existing.ProxyPort;
            record.ServiceProxies.Add(new ServiceProxyRecord(service, preferredProxyPort, port));
        }
        return port;
    }

    /// <summary>唤醒一条正在退避中的重连，或重启一条已达上限的链路。</summary>
    public bool RetryLink(string id)
    {
        lock (_gate)
        {
            if (!_links.TryGetValue(id, out var record)) return false;
            if (record.ReconnectState == "connected") return true;

            if (_runtimes.TryGetValue(id, out var runtime))
            {
                runtime.Wake.TrySetResult();
                return true;
            }
            if (record.ReconnectState == "failed")
            {
                var cts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
                var created = new LinkRuntime { LoopCts = cts, Peer = record.Peer, FromDiscovery = record.FromDiscovery };
                _runtimes[id] = created;
                record.ReconnectState = "reconnecting";
                record.ReconnectAttempts = 0;
                record.LastReconnectError = null;
                _ = Task.Run(() => ReconnectLoopAsync(record, created));
                return true;
            }
            return false;
        }
    }

    public bool RemoveLink(string id)
    {
        LinkRuntime? runtime;
        LinkRecord? record;
        lock (_gate)
        {
            if (!_links.Remove(id, out record)) return false;
            _runtimes.Remove(id, out runtime);
        }
        CancelRuntime(runtime);
        try { record.Link.Dispose(); } catch { }
        return true;
    }

    /// <summary>控制面 /v1/status 的响应体。</summary>
    public object Status(object? auth = null)
    {
        var caps = PlatformSupport.QuicLink;
        return new
        {
            ok = true,
            version = Version,
            protocol_version = ProtocolVersion,
            udp_port = UdpPort,
            target_port = TargetPort,
            identity_fingerprint = Identity.Fingerprint,
            auth = auth ?? LithicTokenGate.OpenDescriptor(),
            reconnect = new
            {
                enabled = Reconnect.Enabled,
                base_delay_ms = (int)Reconnect.EffectiveBaseDelay.TotalMilliseconds,
                max_delay_ms = (int)Reconnect.EffectiveMaxDelay.TotalMilliseconds,
                max_attempts = Reconnect.EffectiveMaxAttempts,
                connect_timeout_ms = (int)Reconnect.EffectiveConnectTimeout.TotalMilliseconds,
            },
            link = new
            {
                can_initiate_quic = caps.CanInitiateQuic,
                can_host_quic = caps.CanHostQuic,
                quic_unavailable_reason = PlatformSupport.QuicUnavailableReason,
            },
            discovery = new
            {
                enabled = Discovery is not null,
                service_type = LanDiscovery.DefaultServiceType,
                peers = Peers.Count,
            },
            services = Services.Snapshot(),
            links = Links.Select(l => l.ToDto()).ToArray(),
        };
    }

    public void Dispose()
    {
        _cts.Cancel();
        LinkRecord[] records;
        LinkRuntime[] runtimes;
        lock (_gate)
        {
            records = [.. _links.Values];
            runtimes = [.. _runtimes.Values];
            _links.Clear();
            _runtimes.Clear();
            _offers.Clear();
        }
        foreach (var rt in runtimes) CancelRuntime(rt);
        foreach (var record in records)
        {
            try { record.Link.Dispose(); } catch { }
        }
        try { Discovery?.DisposeAsync().AsTask().Wait(TimeSpan.FromSeconds(2)); } catch { }
        Identity.Dispose();
        _cts.Dispose();
    }

    private async Task<(DiscoveredPeer Peer, bool FromDiscovery)> ResolvePeerAsync(string? code, string? peerFingerprint)
    {
        if (!string.IsNullOrWhiteSpace(code))
        {
            if (!P2POffer.TryDecode(code, out var offer, out var decodeError) || offer is null)
                throw new ArgumentException($"握手码无效：{decodeError}", nameof(code));
            if (offer.IsExpired())
                throw new ArgumentException("握手码已过期（10 分钟有效）", nameof(code));

            var eps = offer.Candidates.Select(P2PCandidate.TryParse)
                .Where(x => x is not null).Select(x => x!).ToArray();
            if (eps.Length == 0)
                throw new ArgumentException("握手码中没有可用的候选地址", nameof(code));

            return (new DiscoveredPeer
            {
                PublicKey = offer.PublicKey,
                Nonce = offer.Nonce,
                Candidates = eps,
                DeviceName = offer.DeviceName,
                AppVersion = offer.AppVersion,
                Label = offer.Label,
                CanListen = true,
                CanConnect = true,
                LastSeenUtc = DateTime.UtcNow,
            }, false);
        }

        if (!string.IsNullOrWhiteSpace(peerFingerprint))
        {
            if (!Peers.TryGetValue(peerFingerprint, out var peer))
                throw new KeyNotFoundException($"未发现指纹为 {peerFingerprint} 的局域网对端");
            return (peer, true);
        }

        throw new ArgumentException("必须提供 code 或 peer_fingerprint");
    }

    private AutoLinkOptions BuildOptions(int preferredProxyPort, IPEndPoint? preferredEndpoint, int? localUdpPort = null) => new()
    {
        LocalPort = localUdpPort ?? UdpPort,
        TargetPort = TargetPort,
        // 实时视图：断线期间新增/注销的服务在重连后自动重挂，在线注册同样立即生效
        Services = Services.LiveView,
        ResolveService = Services.ResolveService,
        PreferredProxyPort = preferredProxyPort,
        ConnectTimeout = Reconnect.EffectiveConnectTimeout,
        PreferredEndpoint = preferredEndpoint,
    };

    private Task<AutoLink> EstablishAsync(DiscoveredPeer peer, AutoLinkOptions options, CancellationToken ct)
        => LinkFactory is not null
            ? LinkFactory(peer, options, ct)
            : AutoLinker.EstablishAsync(Identity, peer, MyNonce, options, ct);

    private void OnLinkLost(LinkRecord record, AutoLink lostLink, string reason)
    {
        if (!Reconnect.Enabled)
        {
            RemoveLink(record.Id);
            return;
        }

        AutoLink? oldLink;
        LinkRuntime runtime;
        lock (_gate)
        {
            // 忽略旧链路迟到的断线事件，避免把刚重连好的链路又踢进重连
            if (!_links.ContainsKey(record.Id) || !ReferenceEquals(record.Link, lostLink)) return;

            if (record.IsHost)
            {
                // 房主只关掉了那条连接，QUIC 监听仍然活着，服务表是实时视图（断线期间新增服务已自动生效）。
                // 重建监听会撞上 Windows MsQuic 的 UDP 端口复用竞态，还会误伤中枢上的其他设备；
                // 这里只需清掉断线提示，等加入者自己按退避重连回来即可。
                record.ReconnectState = "connected";
                record.LastReconnectError = null;
                return;
            }

            // 同一条链路可能同时从心跳超时和看门狗报断，只启动一轮重连
            if (_runtimes.ContainsKey(record.Id)) return;

            oldLink = record.Link;
            var cts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
            runtime = new LinkRuntime { LoopCts = cts, Peer = record.Peer, FromDiscovery = record.FromDiscovery };
            _runtimes[record.Id] = runtime;
            record.ReconnectState = "reconnecting";
            record.ReconnectAttempts = 0;
            record.LastReconnectError = reason;
        }

        // 旧链路必须在重连前释放，并等它的异步收尾真正回收 UDP/TCP 端口：
        // Stop() 为了不卡 UI 线程不等待收尾，守护进程在后台等，避免新连接打进尚未关闭的旧端点。
        _ = Task.Run(async () =>
        {
            try
            {
                oldLink?.Dispose();
                if (oldLink is not null)
                    await oldLink.Tunnel.WaitForCleanupAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false);
            }
            catch { }
            await ReconnectLoopAsync(record, runtime).ConfigureAwait(false);
        });
    }

    private async Task ReconnectLoopAsync(LinkRecord record, LinkRuntime runtime)
    {
        var ct = runtime.LoopCts.Token;
        var delay = Reconnect.EffectiveBaseDelay;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                // 先退避：给旧隧道释放端口的时间，也避免对端没起来时把 CPU 打满
                using (var waitCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                {
                    var delayTask = Task.Delay(delay, waitCts.Token);
                    await Task.WhenAny(delayTask, runtime.Wake.Task).ConfigureAwait(false);
                    waitCts.Cancel();
                }
                if (ct.IsCancellationRequested) return;
                runtime.Wake = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

                int attempt;
                lock (_gate) attempt = ++record.ReconnectAttempts;

                try
                {
                    // 发现建链优先用最新的 mDNS 候选；握手码建链沿用首次解析出的候选地址
                    var peer = record.FromDiscovery && Peers.TryGetValue(record.PeerFingerprint, out var fresh)
                        ? fresh
                        : runtime.Peer;

                    // 加入者重连换一个空闲本地 UDP 端口，避开旧 MsQuic 端点未完全回收时的端口复用竞态；
                    // 房主必须保持原 UdpPort（握手码与 mDNS 都通告这个端口）。
                    int localUdp = record.IsHost ? UdpPort : P2PTunnel.PickFreeUdpPort(UdpPort);
                    // 建链必须用守护进程生命周期令牌：P2PTunnel 会把建链令牌链进自己的 _cts，
                    // 若传循环令牌，成功后取消循环就会把刚建好的新链路一并杀掉。
                    var newLink = await EstablishAsync(peer,
                        BuildOptions(record.ProxyPort, record.LastEndpoint, localUdp), _cts.Token)
                        .ConfigureAwait(false);

                    ServiceProxyRecord[] proxies;
                    lock (_gate)
                    {
                        if (ct.IsCancellationRequested || !_links.ContainsKey(record.Id))
                        {
                            newLink.Dispose();
                            return;
                        }
                        record.Link = newLink;
                        record.IsHost = newLink.IsHost;
                        record.ProxyPort = newLink.ProxyPort;
                        record.LastEndpoint = newLink.RemoteEndPoint ?? record.LastEndpoint;
                        record.Peer = peer;
                        record.LinkedAtUtc = DateTimeOffset.UtcNow;
                        record.LastReconnectedAtUtc = record.LinkedAtUtc;
                        record.ReconnectState = "connected";
                        record.LastReconnectError = null;
                        // 先订阅新链路的断线事件，再解除重连中标记，避免中间窗口漏掉二次断线
                        newLink.LinkLost += reason => OnLinkLost(record, newLink, reason);
                        _runtimes.Remove(record.Id);
                        proxies = record.ServiceProxies.ToArray();
                    }
                    // 重连后按原端口重挂所有具名服务代理（rlrs.<app_id> / xfer.<uuid>），
                    // 让生态客户端的连接地址保持不变；单个失败不影响其余服务
                    foreach (var p in proxies)
                    {
                        try
                        {
                            int port = newLink.Tunnel.AddServiceProxy(p.Service, p.ProxyPort);
                            lock (_gate)
                            {
                                int idx = record.ServiceProxies.FindIndex(x => string.Equals(x.Service, p.Service, StringComparison.Ordinal));
                                if (idx >= 0) record.ServiceProxies[idx] = record.ServiceProxies[idx] with { ProxyPort = port };
                            }
                        }
                        catch { /* 单个代理重挂失败不阻断其它服务 */ }
                    }
                    // 只释放、不取消循环令牌（避免任何仍链着它的对象被误杀）
                    DisposeRuntime(runtime);
                    LinkReconnected?.Invoke(record);
                    return;
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                catch (Exception ex)
                {
                    lock (_gate) record.LastReconnectError = ex.Message;
                    int max = Reconnect.EffectiveMaxAttempts;
                    if (max > 0 && attempt >= max)
                    {
                        lock (_gate)
                        {
                            record.ReconnectState = "failed";
                            _runtimes.Remove(record.Id);
                        }
                        LinkReconnectFailed?.Invoke(record, ex.Message);
                        return;
                    }
                    delay = TimeSpan.FromTicks(Math.Min(delay.Ticks * 2, Reconnect.EffectiveMaxDelay.Ticks));
                }
            }
        }
        finally
        {
            DisposeRuntime(runtime);
        }
    }

    private static void CancelRuntime(LinkRuntime? runtime)
    {
        if (runtime is null) return;
        try { runtime.LoopCts.Cancel(); } catch { }
        runtime.Wake.TrySetResult();
        DisposeRuntime(runtime);
    }

    private static void DisposeRuntime(LinkRuntime runtime)
    {
        try { runtime.LoopCts.Dispose(); } catch { }
    }

    private sealed class LinkRuntime
    {
        public required CancellationTokenSource LoopCts { get; init; }
        public TaskCompletionSource Wake { get; set; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public required DiscoveredPeer Peer { get; init; }
        public required bool FromDiscovery { get; init; }
    }
}
