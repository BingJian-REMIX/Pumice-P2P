using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Pumice.P2P.Discovery;

/// <summary>局域网自动发现参数。</summary>
public sealed class LanDiscoveryOptions
{
    /// <summary>本机身份。公钥会广播出去，私钥不外泄。</summary>
    public required P2PIdentity Identity { get; init; }

    /// <summary>要通告的打洞 / 隧道 UDP 端口（对端据此推导候选地址）。</summary>
    public required int Port { get; init; }

    public string DeviceName { get; init; } = Environment.MachineName;
    public string AppVersion { get; init; } = "";

    /// <summary>可选的自定义标签，显示在对方的设备列表里。</summary>
    public string? Label { get; init; }

    /// <summary>多久主动查询一次。10 秒是 mDNS 的常见节奏，再快对路由器没有好处。</summary>
    public TimeSpan QueryInterval { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>多久没再听到某台设备就判定它离线。</summary>
    public TimeSpan PeerTimeout { get; init; } = TimeSpan.FromSeconds(45);

    /// <summary>
    /// 服务类型。同一局域网里用不同服务名的产品互不可见 ——
    /// 想隔离（例如测试环境与正式环境并存）时改它，否则保持默认。
    /// </summary>
    public string ServiceType { get; init; } = LanDiscovery.DefaultServiceType;

    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(Identity, nameof(Identity));
        if (Port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(Port));
        if (QueryInterval <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(QueryInterval));
        if (PeerTimeout <= QueryInterval) throw new ArgumentOutOfRangeException(nameof(PeerTimeout));
        if (string.IsNullOrWhiteSpace(ServiceType)) throw new ArgumentException("服务名不能为空", nameof(ServiceType));
    }
}

/// <summary>
/// 局域网零配置发现：用 mDNS（DNS-SD 的一小部分）在同一网段里自动找到其他节点。
/// <para>
/// 发现结果里带着公钥与 nonce，因此<strong>不再需要人工传两次握手码</strong>：
/// 拿到 <see cref="DiscoveredPeer"/> 就能直接推导会话密钥、打洞、建隧道。
/// </para>
/// <para>
/// 在 5353 端口被系统 mDNS 服务占用、且不允许复用的平台上会自动降级：
/// 仍能发现别人（查询带 QU 位，请对方单播回应），但别人发现不了本机。
/// </para>
/// </summary>
public sealed class LanDiscovery : IAsyncDisposable
{
    public const string DefaultServiceType = "_pumice-p2p._udp.local";

    /// <summary>
    /// 同一台设备最多记几个候选地址。笔记本换 Wi-Fi、插网线、切 IPv6 隐私地址都会新增一个，
    /// 留 8 个足够覆盖「同时在线的那几个网卡」，再多就是历史残留了。
    /// </summary>
    internal const int MaxEndPointsPerPeer = 8;

    /// <summary>
    /// Android 上组播需要 <c>WifiManager.MulticastLock</c>，否则 WiFi 驱动会把组播包滤掉。
    /// 本库不引用 Android API，宿主在 <see cref="StartAsync"/> 前设置这个委托即可；
    /// 非 Android 平台留空。
    /// </summary>
    public static Func<IDisposable?>? MulticastLockFactory { get; set; }

    private readonly LanDiscoveryOptions _options;
    private readonly string _serviceType;
    private readonly string _shortId;
    private readonly string _instanceName;
    private readonly byte[] _myNonce;
    private readonly Socket _socket;
    private readonly bool _querable;
    private readonly Dictionary<string, PeerState> _peers = new();
    private readonly CancellationTokenSource _cts = new();

    private readonly List<Task> _loops = new();
    private IDisposable? _multicastLock;
    private int _disposed;

    private LanDiscovery(LanDiscoveryOptions options, Socket socket, bool querable)
    {
        _options = options;
        _serviceType = options.ServiceType;
        _myNonce = P2PIdentity.NewNonce();
        _socket = socket;
        _querable = querable;

        var shortId = Convert.ToHexString(SHA256.HashData(options.Identity.PublicKey)[..8]).ToLowerInvariant();
        _shortId = shortId;
        _instanceName = $"{shortId}.{_serviceType}";
    }

    /// <summary>
    /// 本机广播出去的 nonce。派生会话密钥时要用它
    /// （见 <see cref="DiscoveredPeer.DeriveSessionSecret"/>）—— 它是本机随机生成的，对端拿不到私钥也照样算得出同一个密钥。
    /// </summary>
    public byte[] MyNonce => _myNonce;

    /// <summary>当前在线的对端快照（最近活跃的排前面）。</summary>
    public IReadOnlyList<DiscoveredPeer> Peers
    {
        get
        {
            lock (_peers)
                return _peers.Values.OrderByDescending(p => p.LastSeenUtc).Select(Snapshot).ToList();
        }
    }

    /// <summary>首次发现某台设备，或同一台设备出现了新的候选地址。</summary>
    public event Action<DiscoveredPeer>? PeerFound;

    /// <summary>某台设备超过 <see cref="LanDiscoveryOptions.PeerTimeout"/> 没有回应。</summary>
    public event Action<DiscoveredPeer>? PeerLost;

    /// <summary>
    /// 启动发现。绑定 5353 失败时自动降级而不是抛错 ——
    /// 发现不是关键路径，能看见别人就已经够用了。
    /// </summary>
    public static LanDiscovery Start(LanDiscoveryOptions options, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();

        var (socket, querable) = Bind();
        var discovery = new LanDiscovery(options, socket, querable);

        try
        {
            discovery._multicastLock = MulticastLockFactory?.Invoke();
        }
        catch
        {
            // 拿不到锁最多是收不到组播，不影响其它功能
        }

        var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, discovery._cts.Token);
        discovery._loops.Add(Task.Run(() => discovery.ReceiveLoopAsync(linked.Token)));
        discovery._loops.Add(Task.Run(() => discovery.QueryLoopAsync(linked.Token)));
        discovery._loops.Add(Task.Run(() => discovery.SweepLoopAsync(linked.Token)));

        return discovery;
    }

    /// <summary>立刻通告一次。启动时无需调用（会随查询自动应答），用于「让对方马上看到我」。</summary>
    public async ValueTask AnnounceAsync(CancellationToken ct = default)
        => await _socket.SendToAsync(BuildAnnouncement(), SocketFlags.None, MulticastEndPoint(), ct)
                        .ConfigureAwait(false);

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;

        try { _cts.Cancel(); } catch { }

        try { await Task.WhenAll(_loops).ConfigureAwait(false); } catch { }

        try { _socket.Close(); } catch { }
        _multicastLock?.Dispose();
        _cts.Dispose();
    }

    // ===== 绑定 =====

    private static (Socket Socket, bool Querable) Bind()
    {
        // 首选 5353：只有绑在这里才能收到别人的组播查询，也就是「能被别人发现」。
        var socket = NewSocket();
        try
        {
            socket.Bind(new IPEndPoint(IPAddress.Any, DnsWire.MulticastPort));
            socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.AddMembership,
                new MulticastOption(DnsWire.MulticastV4, IPAddress.Any));
            socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastTimeToLive, 1);
            socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastLoopback, true);
            return (socket, true);
        }
        catch (SocketException)
        {
            try { socket.Close(); } catch { }
        }

        // 降级：随便绑一个临时端口，只能当查询方。
        var fallback = NewSocket();
        try
        {
            fallback.Bind(new IPEndPoint(IPAddress.Any, 0));
        }
        catch
        {
            fallback.Close();
            throw;
        }
        return (fallback, false);
    }

    private static Socket NewSocket()
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            // 系统自带的 mDNS 服务通常已经占了 5353，必须允许复用才绑得上
            if (OperatingSystem.IsWindows()) socket.ExclusiveAddressUse = false;
            socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        }
        catch
        {
            // 个别平台不支持这些选项，绑不上自然会在 Bind 处暴露
        }
        return socket;
    }

    private static IPEndPoint MulticastEndPoint()
        => new(DnsWire.MulticastV4, DnsWire.MulticastPort);

    // ===== 收发 =====

    private async Task ReceiveLoopAsync(CancellationToken ct)
    {
        var buffer = new byte[2048];

        while (!ct.IsCancellationRequested)
        {
            SocketReceiveFromResult result;
            try
            {
                EndPoint any = new IPEndPoint(IPAddress.Any, 0);
                result = await _socket.ReceiveFromAsync(buffer, SocketFlags.None, any, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { return; }
            catch (ObjectDisposedException) { return; }
            catch (SocketException) { continue; }        // 网络切换、接口抖动：接着收

            var data = buffer.AsSpan(0, result.ReceivedBytes);
            if (!DnsWire.TryParse(data, out var message)) continue;
            if (result.RemoteEndPoint is not IPEndPoint from) continue;

            if (message.IsResponse) HandleResponse(message, from);
            else await HandleQueryAsync(message, from, ct).ConfigureAwait(false);
        }
    }

    private async Task HandleQueryAsync(DnsMessage message, IPEndPoint from, CancellationToken ct)
    {
        var wantsUs = false;
        var unicast = false;

        foreach (var question in message.Questions)
        {
            if (question.Type != DnsType.PTR) continue;
            if (!string.Equals(question.Name, _serviceType, StringComparison.OrdinalIgnoreCase)) continue;
            wantsUs = true;
            unicast |= question.UnicastResponse;
        }

        if (!wantsUs || !_querable) return;

        try
        {
            // QU 位是对方的请求：能单播就别占着组播频道
            var target = unicast ? from : MulticastEndPoint();
            await _socket.SendToAsync(BuildAnnouncement(), SocketFlags.None, target, ct).ConfigureAwait(false);
        }
        catch { /* 对方已经走了，或接口不可用 */ }
    }

    private void HandleResponse(DnsMessage message, IPEndPoint from)
    {
        string? instance = null;
        foreach (var answer in message.Answers)
        {
            if (answer.Type != DnsType.PTR) continue;
            if (!string.Equals(answer.Name, _serviceType, StringComparison.OrdinalIgnoreCase)) continue;
            instance = answer.Target;
            break;
        }

        if (instance is null) return;
        if (string.Equals(instance, _instanceName, StringComparison.OrdinalIgnoreCase)) return;   // 自己

        ushort port = 0;
        var txt = new Dictionary<string, string>(4, StringComparer.Ordinal);

        foreach (var answer in message.Answers)
        {
            if (!string.Equals(answer.Name, instance, StringComparison.OrdinalIgnoreCase)) continue;

            if (answer.Type == DnsType.SRV && DnsWire.TryReadSrvPort(answer.RData, out var srvPort))
            {
                port = srvPort;
            }
            else if (answer.Type == DnsType.TXT)
            {
                foreach (var pair in DnsWire.ReadTxt(answer.RData)) txt[pair.Key] = pair.Value;
            }
        }

        // TXT 里的端口优先：它不依赖 SRV 的目标名解析，是更可靠的那一份
        if (txt.TryGetValue("pt", out var portText) && int.TryParse(portText, out var parsedPort)
            && parsedPort is > 0 and <= 65535)
        {
            port = (ushort)parsedPort;
        }

        if (port == 0) return;
        if (!txt.TryGetValue("pk", out var pkText)) return;
        if (!txt.TryGetValue("nc", out var ncText)) return;

        var publicKey = FromBase64Url(pkText);
        var nonce = FromBase64Url(ncText);
        if (!P2PIdentity.IsValidPublicKey(publicKey) || nonce is not { Length: > 0 }) return;

        var endpoint = new IPEndPoint(from.Address, port);
        DiscoveredPeer? snapshot = null;

        lock (_peers)
        {
            var key = P2POffer.ComputeFingerprint(publicKey!);

            if (!_peers.TryGetValue(key, out var state))
            {
                state = new PeerState
                {
                    PublicKey = publicKey!,
                    Nonce = nonce!,
                    DeviceName = txt.GetValueOrDefault("dev", ""),
                    AppVersion = txt.GetValueOrDefault("ver", ""),
                    Label = txt.GetValueOrDefault("lab"),
                    CanListen = txt.GetValueOrDefault("cap", "").Contains('l'),
                    CanConnect = txt.GetValueOrDefault("cap", "").Contains('c'),
                    LastSeenUtc = DateTime.UtcNow
                };
                _peers[key] = state;
                state.AddEndpoint(endpoint);
                snapshot = Snapshot(state);
            }
            else
            {
                // 已知设备：只有出现新候选地址才值得再通知一次，否则每 10 秒一次响应会刷屏
                if (state.AddEndpoint(endpoint)) snapshot = Snapshot(state);
                state.LastSeenUtc = DateTime.UtcNow;
            }
        }

        if (snapshot is not null) PeerFound?.Invoke(snapshot);
    }

    // ===== 循环 =====

    private async Task QueryLoopAsync(CancellationToken ct)
    {
        // 能绑 5353 时用标准做法（QU=0，对方组播回应）：同网段的每个实例都收得到，
        // 不依赖对方能否把单播准确送回我们的端口。降级到临时端口后只能靠 QU=1 请对方单播。
        var query = DnsWire.BuildQuery(_serviceType, DnsType.PTR, unicastResponse: !_querable);

        while (!ct.IsCancellationRequested)
        {
            try
            {
                await _socket.SendToAsync(query, SocketFlags.None, MulticastEndPoint(), ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { return; }
            catch { /* 没网卡、接口刚断：下一轮再试 */ }

            try { await Task.Delay(_options.QueryInterval, ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
        }
    }

    private async Task SweepLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { await Task.Delay(TimeSpan.FromSeconds(5), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }

            List<DiscoveredPeer> lost = new();
            lock (_peers)
            {
                foreach (var state in _peers.Values)
                {
                    if (DateTime.UtcNow - state.LastSeenUtc < _options.PeerTimeout) continue;
                    lost.Add(Snapshot(state));
                }
                foreach (var peer in lost) _peers.Remove(peer.Fingerprint);
            }

            foreach (var peer in lost) PeerLost?.Invoke(peer);
        }
    }

    // ===== 通告 =====

    private byte[] BuildAnnouncement()
    {
        var txt = new List<string>(6)
        {
            "pk=" + Base64Url(_options.Identity.PublicKey),
            "nc=" + Base64Url(_myNonce),
            "pt=" + _options.Port,
            "dev=" + TruncateUtf8(_options.DeviceName, 63),
            "ver=" + TruncateUtf8(_options.AppVersion, 32),
            "cap=" + Caps
        };

        if (!string.IsNullOrWhiteSpace(_options.Label))
            txt.Add("lab=" + TruncateUtf8(_options.Label!, 40));

        // 只发 PTR / SRV / TXT：A 记录要求知道「对端可达的那个本机地址」，
        // 多网卡下猜错反而误导，而我们自己的解析器本来就用报文的源 IP 推导候选。
        var records = new List<OutRecord>(3)
        {
            DnsWire.Ptr(_serviceType, _instanceName),
            DnsWire.Srv(_instanceName, (ushort)_options.Port, $"{_shortId}.local"),
            DnsWire.Txt(_instanceName, txt)
        };

        return DnsWire.BuildResponse(records);
    }

    /// <summary>本机能力标记：l = 能当房主，c = 能主动连出。Android 只有 l。</summary>
    private static string Caps
        => (PlatformSupport.QuicListenSupported ? "l" : "") + (PlatformSupport.QuicConnectSupported ? "c" : "");

    private static DiscoveredPeer Snapshot(PeerState state) => new()
    {
        PublicKey = state.PublicKey,
        Nonce = state.Nonce,
        // 最近见到的排前面：自动建连按顺序逐个试，过期的地址排在前面就等于先白等几轮超时。
        Candidates = Enumerable.Reverse(state.EndPoints).ToList(),
        DeviceName = state.DeviceName,
        AppVersion = state.AppVersion,
        Label = state.Label,
        CanListen = state.CanListen,
        CanConnect = state.CanConnect,
        LastSeenUtc = state.LastSeenUtc
    };

    // ===== 工具 =====

    private static string Base64Url(byte[] data)
        => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[]? FromBase64Url(string text)
    {
        var padded = text.Replace('-', '+').Replace('_', '/');
        padded = (padded.Length % 4) switch
        {
            2 => padded + "==",
            3 => padded + "=",
            0 => padded,
            _ => text                                         // 长度非法，交给下面的异常处理
        };

        try { return Convert.FromBase64String(padded); }
        catch { return null; }
    }

    /// <summary>按 UTF-8 字节数截断，且不切断多字节字符。</summary>
    private static string TruncateUtf8(string text, int maxBytes)
    {
        var bytes = Encoding.UTF8.GetBytes(text);
        if (bytes.Length <= maxBytes) return text;

        var cut = maxBytes;
        while (cut > 0 && (bytes[cut] & 0xC0) == 0x80) cut--;
        return Encoding.UTF8.GetString(bytes, 0, cut);
    }

    private sealed class PeerState
    {
        public required byte[] PublicKey { get; init; }
        public required byte[] Nonce { get; init; }
        public required string DeviceName { get; init; }
        public string AppVersion { get; init; } = "";
        public string? Label { get; init; }
        public bool CanListen { get; init; }
        public bool CanConnect { get; init; }
        /// <summary>
        /// 见过这个设备的地址，最近见到的排在最后。
        /// 用有序列表而不是集合：一台设备会换地址（DHCP 续租、双网卡、IPv6 隐私地址），
        /// 必须能分辨哪个是新的、哪个已经没用了。
        /// </summary>
        public List<IPEndPoint> EndPoints { get; } = new();

        /// <summary>登记一个候选地址；是否是新地址。</summary>
        public bool AddEndpoint(IPEndPoint endpoint)
        {
            if (EndPoints.Contains(endpoint)) return false;

            EndPoints.Add(endpoint);

            // 不设上限的话，长期运行的设备会把所有用过的地址一直留着：
            // 自动建连是逐个试的，列表越长，成功要等的时间越离谱。
            if (EndPoints.Count > MaxEndPointsPerPeer) EndPoints.RemoveAt(0);
            return true;
        }
        public DateTime LastSeenUtc { get; set; }
    }
}
