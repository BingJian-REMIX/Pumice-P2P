using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

// 分析器按 API 上的 SupportedOSPlatformGuard 判定「Android 不支持 QUIC」，于是把每一处
// Quic* 调用都标成 CA1416。这是真的（Android 没有 MsQuic 后端），但本类本来就把平台判定
// 放在运行期：入口方法先查 PlatformSupport.QuicSupported 再往下走。
// 不抑制的话，任何消费者只要在 Android 目标上引用本库就会收到几十条警告。
#pragma warning disable CA1416

namespace Pumice.P2P;

/// <summary>
/// 广域网直连的隧道：把 TCP 连接塞进一条 QUIC 连接里。
/// <code>
/// 本地客户端 ──TCP──&gt; 127.0.0.1:25565（本地代理）
///                           │
///                    每条 TCP 连接 = 一条 QUIC 双向流
///                           │
///                   对方 ──TCP──&gt; 127.0.0.1:目标端口
/// </code>
/// 为什么要走 QUIC 而不是裸 TCP：QUIC 自带 TLS 加密与丢包重传，
/// 而我们拿到的只是一个 NAT 洞，链路质量没保证；另外 QUIC 的多流正好映射多个 TCP 连接
/// （一个客户端会开好几条），自己造 TCP-over-UDP 会重蹈 TCP-in-TCP 的性能陷阱。
/// <para>
/// 房主侧支持**流级服务路由**：一条隧道可以被多个软件共用，每条流自己声明要连哪个服务
/// （见 <see cref="StartHostAsync"/> 的 <c>services</c> 与 <see cref="AddServiceProxy"/>），
/// 因此单个 QUIC 连接、单个 UDP 端口就能承载整个软件生态，而不是每个服务开一条隧道。
/// </para>
/// </summary>
public sealed class P2PTunnel : IDisposable
{
    /// <summary>应用层协议名（双方必须对上，否则握手立刻被拒）。</summary>
    public const string Alpn = "chert-p2p";

    /// <summary>Minecraft 默认端口：本地代理优先占它，被占用了再往后找。</summary>
    public const int PreferredProxyPort = 25565;

    /// <summary>找本地端口时最多往后试几个（试太多会让用户搞不清该连哪个）。</summary>
    private const int ProxyPortTries = 12;

    private const byte RoleClient = 1;
    private const byte RoleAccept = 1;
    private const byte RoleReject = 0;

    /// <summary>每条数据流的第一个字节：这一条是转发 Minecraft 数据的。</summary>
    private const byte ChanData = 1;

    /// <summary>每条数据流的第一个字节：这一条只是保活心跳，不转发任何数据。</summary>
    private const byte ChanPing = 2;

    /// <summary>
    /// 每条数据流的第一个字节：这一条自带目标服务名（后跟 1 字节长度 + UTF-8 名称），
    /// 房主据此把流转到对应的本地服务，而不是默认端口。中枢靠它用一个连接承载多个软件。
    /// </summary>
    private const byte ChanRoute = 3;

    /// <summary>服务名的最大字节数（长度前缀只有 1 字节，留出上限防止读到大包）。</summary>
    private const int MaxServiceNameBytes = 128;

    /// <summary>流被拒时的 QUIC 中止码：房主不认识这个服务名（或房主没开服务路由）。</summary>
    private const int RouteNoSuchService = 0x5003;

    /// <summary>心跳的应答字节（内容无所谓，收到就算活着）。</summary>
    private const byte Pong = 1;

    /// <summary>
    /// 心跳间隔。选 15 秒是被两件事夹出来的：NAT 的 UDP 映射常见 30～60 秒不通信就回收，
    /// 而 Minecraft 在加载地形、切维度时空窗可以到十几秒 —— 再密就是白送流量了。
    /// </summary>
    public static readonly TimeSpan KeepAliveInterval = TimeSpan.FromSeconds(15);

    /// <summary>单次心跳等多久算没回音。</summary>
    public static readonly TimeSpan KeepAliveTimeout = TimeSpan.FromSeconds(5);

    /// <summary>连续几次心跳没回音就判定链路断了（15×3+5 ≈ 50 秒，足够扛过一次 Wi-Fi 抖动）。</summary>
    public const int MissedBeatsBeforeLost = 3;

    /// <summary>房主侧：多久没有一点动静就认为对方掉线了（心跳 15 秒一次，给到 60 秒容错）。</summary>
    public static readonly TimeSpan HostSilenceLimit = TimeSpan.FromSeconds(60);

    private readonly byte[] _sessionSecret = Array.Empty<byte>();
    private CancellationTokenSource? _cts;
    private QuicListener? _listener;
    private QuicConnection? _connection;
    /// <summary>本地代理端口。一个隧道可以有多个：默认服务一个，每个具名服务再各一个。</summary>
    private readonly List<TcpListener> _proxies = new();

    private long _lastActivityTicks = DateTime.UtcNow.Ticks;
    private int _linkLostRaised;
    private bool _disposed;

    /// <summary>判定链路已断（参数是人话描述）。UI 应当提示可以重连，而不是继续显示「已连接」。</summary>
    public event Action<string>? LinkLost;

    /// <summary>最后一次在这条链路上看到动静的时间（UTC）。中枢接多台设备时取最近的那一次。</summary>
    public DateTime LastActivityUtc => new(Interlocked.Read(ref _lastActivityTicks), DateTimeKind.Utc);

    /// <summary>
    /// 当前平台能否以**房主**身份启动 QUIC 监听（被对方连入）。
    /// Windows 由运行时自带 MsQuic，Linux 需要系统装 libmsquic，macOS 没有 MsQuic 后端，
    /// Android 能监听（但连不出去，见 <see cref="CanConnect"/>）。判定集中在 <see cref="PlatformSupport"/>。
    /// </summary>
    public static bool IsSupported => PlatformSupport.QuicListenSupported;

    /// <summary>
    /// 当前平台能否以**加入者**身份对外发起 QUIC 连接。
    /// Android 上为 false：.NET 缺少 OpenSSL 加密层，握手校验对端证书时会抛异常。
    /// </summary>
    public static bool CanConnect => PlatformSupport.QuicConnectSupported;

    /// <summary>监听不可用时的原因与处理办法（按平台给出，不再是一句「需要 Windows 11」）。</summary>
    public static string UnsupportedReason => PlatformSupport.QuicUnavailableReason;

    /// <summary>发起连接不可用时的原因；可用时为空串。</summary>
    public static string ConnectUnsupportedReason => PlatformSupport.QuicConnectUnavailableReason;

    public bool Busy => _listener is not null || _connection is not null;

    public P2PTunnel(byte[] sessionSecret)
    {
        ArgumentNullException.ThrowIfNull(sessionSecret);
        if (sessionSecret.Length == 0) throw new ArgumentException("会话密钥不能为空", nameof(sessionSecret));
        _sessionSecret = sessionSecret;
    }

    // ===== 房主：监听 QUIC，把入站流转到本机 MC =====

    /// <summary>
    /// 房主端启动 QUIC 监听。必须在**打洞之后**调用，且用与打洞相同的本地端口
    /// （同一个源端口才能命中刚才在 NAT 上戳开的映射）。
    /// </summary>
    /// <param name="localUdpPort">本地 UDP 端口（与握手码里通告的一致）。</param>
    /// <param name="targetPort">默认目标端口：流没有声明服务时（含老版本对端）一律走这里。</param>
    /// <param name="services">
    /// 可选的服务名 → 本地端口表。声明了服务的流会按名查表，查不到则直接断开该流。
    /// 中枢要同时服务多个软件时用它：一个 UDP 端口、一条 QUIC 连接即可承载全部。
    /// </param>
    public async Task StartHostAsync(int localUdpPort, int targetPort, CancellationToken ct = default,
                                     IReadOnlyDictionary<string, int>? services = null)
    {
        EnsureQuicAvailable();
        EnsureFresh();
        _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);

        var options = new QuicListenerOptions
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Any, localUdpPort),
            ApplicationProtocols = new List<SslApplicationProtocol> { new(Alpn) },
            ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(new QuicServerConnectionOptions
            {
                DefaultCloseErrorCode = 0,
                DefaultStreamErrorCode = 0,
                IdleTimeout = TimeSpan.FromMinutes(5),
                MaxInboundBidirectionalStreams = 64,
                ServerAuthenticationOptions = new SslServerAuthenticationOptions
                {
                    ApplicationProtocols = new List<SslApplicationProtocol> { new(Alpn) },
                    ServerCertificate = CreateEphemeralCertificate(),
                    ClientCertificateRequired = false
                }
            })
        };

        _listener = await QuicListener.ListenAsync(options, _cts.Token).ConfigureAwait(false);
        _ = Task.Run(() => AcceptLoopAsync(targetPort, services, _cts.Token), _cts.Token);

        // 房主不主动心跳（它是被连的一方），改由看门狗盯「多久没动静」：
        // 对端一旦拔网线或笔记本合盖，QUIC 不会立刻报错，只有静默时间能说明问题。
        // 注意看门狗是**每条连接一个**（见 ServeHostConnectionAsync）：中枢同时接着多台设备，
        // 拿实例级的最后活动时间去判，一台在传数据就会把另一台掉线掩盖掉。
    }

    // ===== 加入者：连对方，并在本机开 Minecraft 要连的端口 =====

    /// <summary>
    /// 加入者端连接对方，成功后在本机监听 TCP；返回实际监听的端口（可能不是 25565）。
    /// </summary>
    public async Task<int> ConnectAsync(int localUdpPort, IPEndPoint peerEndPoint, int preferredProxyPort, CancellationToken ct = default)
    {
        EnsureCanConnect();
        EnsureFresh();
        _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);

        var localAddress = peerEndPoint.AddressFamily == AddressFamily.InterNetworkV6
            ? IPAddress.IPv6Any
            : IPAddress.Any;

        var options = new QuicClientConnectionOptions
        {
            RemoteEndPoint = peerEndPoint,
            // 关键：从打洞时用过的那个端口出去。换端口等于换一条 NAT 映射，刚才的洞就白戳了。
            LocalEndPoint = new IPEndPoint(localAddress, localUdpPort),
            DefaultCloseErrorCode = 0,
            DefaultStreamErrorCode = 0,
            IdleTimeout = TimeSpan.FromMinutes(5),
            ClientAuthenticationOptions = new SslClientAuthenticationOptions
            {
                ApplicationProtocols = new List<SslApplicationProtocol> { new(Alpn) },
                // 证书是每次连接临时生成的自签证书，本来就没有可信颁发方 —— 校验链毫无意义。
                // 真正的身份验证紧接着在应用层做（用 X25519 派生的会话密钥挑战—应答）。
                RemoteCertificateValidationCallback = (_, _, _, _) => true
            }
        };

        _connection = await QuicConnection.ConnectAsync(options, _cts.Token).ConfigureAwait(false);

        // 第一条流是控制流：互相出题，证明自己持有对方公钥对应的私钥
        await using var control = await _connection.OpenOutboundStreamAsync(QuicStreamType.Bidirectional, _cts.Token)
                                                    .ConfigureAwait(false);
        if (!await HandshakeAsClientAsync(control, _cts.Token).ConfigureAwait(false))
            throw new InvalidOperationException("对方没通过身份验证（会话密钥不一致）");

        var proxy = BindProxy(preferredProxyPort, out var port);
        AddProxy(proxy);
        _ = Task.Run(() => ProxyLoopAsync(proxy, _connection, _cts.Token, service: null), _cts.Token);

        // 心跳由加入者发：它持有那条 QUIC 连接，也只有它在持续观察对端。
        // 不是为了「显得在线」——NAT 的映射一段时间没流量就被回收，洞没了隧道也就断了。
        _ = Task.Run(() => KeepAliveLoopAsync(_connection, _cts.Token), _cts.Token);
        return port;
    }

    /// <summary>
    /// 在已建立的隧道上再开一个本地代理端口，专供某个具名服务。
    /// 房主在 <see cref="StartHostAsync"/> 里注册了服务表时，本机连这个端口就等于连对方那个服务。
    /// 一个 QUIC 连接可以同时挂多个这样的端口，因此不必为每个软件单独开隧道。
    /// </summary>
    /// <param name="service">服务名，必须与房主注册的完全一致（区分大小写）。</param>
    /// <param name="preferredProxyPort">优先占用的本地端口，被占则顺延；传 0 表示从 25565 附近开始挑。</param>
    /// <returns>实际监听的本地端口。</returns>
    public int AddServiceProxy(string service, int preferredProxyPort = 0)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(service);

        if (Encoding.UTF8.GetByteCount(service) > MaxServiceNameBytes)
            throw new ArgumentException($"服务名最多 {MaxServiceNameBytes} 字节", nameof(service));

        var connection = _connection ?? throw new InvalidOperationException("隧道还没连上，先调 ConnectAsync");
        var ct = _cts?.Token ?? throw new InvalidOperationException("隧道还没连上，先调 ConnectAsync");

        var proxy = BindProxy(preferredProxyPort <= 0 ? PreferredProxyPort : preferredProxyPort, out var port);
        AddProxy(proxy);
        _ = Task.Run(() => ProxyLoopAsync(proxy, connection, ct, service), ct);
        return port;
    }

    private void AddProxy(TcpListener proxy)
    {
        lock (_proxies) _proxies.Add(proxy);
    }

    /// <summary>挑一个空闲的本地端口。被占用时不要硬抢 —— 用户本机可能正开着服务端。</summary>
    public static int PickFreePort(int preferred)
    {
        for (var i = 0; i < ProxyPortTries; i++)
        {
            var port = preferred + i;
            try
            {
                var probe = new TcpListener(IPAddress.Loopback, port);
                probe.Start();
                probe.Stop();
                return port;
            }
            catch (SocketException) { /* 被占，试下一个 */ }
        }
        return 0;
    }

    /// <summary>
    /// 挑一个空闲的 UDP 端口（打洞用的那个）。
    /// 默认端口写死迟早会撞：别的程序占了、或者上一次没退干净，症状都是「打洞超时」，
    /// 看起来跟路由器不支持直连一模一样 —— 所以宁可往后找一个能用的。
    /// </summary>
    public static int PickFreeUdpPort(int preferred)
    {
        for (var i = 0; i < ProxyPortTries; i++)
        {
            var port = preferred + i;
            try
            {
                using var probe = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                probe.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                probe.Bind(new IPEndPoint(IPAddress.Any, port));
                return port;
            }
            catch (SocketException) { /* 被占，试下一个 */ }
        }
        return 0;
    }

    public void Stop()
    {
        try { _cts?.Cancel(); } catch { /* 取消本身不会失败 */ }
        lock (_proxies)
        {
            foreach (var p in _proxies) { try { p.Stop(); } catch { } }
            _proxies.Clear();
        }
        try { _listener?.DisposeAsync().AsTask().Wait(TimeSpan.FromMilliseconds(300)); } catch { }
        try { _connection?.CloseAsync(0).AsTask().Wait(TimeSpan.FromMilliseconds(300)); } catch { }
        _listener = null;
        _connection = null;
        _cts?.Dispose();
        _cts = null;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        Stop();
    }

    // ===== 房主端循环 =====

    private async Task AcceptLoopAsync(int targetPort, IReadOnlyDictionary<string, int>? services, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && _listener is not null)
        {
            QuicConnection connection;
            try { connection = await _listener.AcceptConnectionAsync(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
            catch { if (ct.IsCancellationRequested) return; continue; }

            _ = Task.Run(async () =>
            {
                try { await ServeHostConnectionAsync(connection, targetPort, services, ct).ConfigureAwait(false); }
                catch { /* 单个连接出问题不影响监听本身 */ }
            }, ct);
        }
    }

    private async Task ServeHostConnectionAsync(QuicConnection connection, int targetPort,
                                                IReadOnlyDictionary<string, int>? services, CancellationToken ct)
    {
        // 这条连接自己的「最后活动时刻」与「已报过断线」标记：
        // 中枢同时接着多台设备，这两个状态都必须按连接分开算 ——
        // 共用一份的话，一台在传数据会把另一台掉线掩盖掉，而一台掉线会让其余连接再也报不出断线。
        var lastActivityTicks = DateTime.UtcNow.Ticks;
        var linkLostRaised = 0;

        void Touch()
        {
            var now = DateTime.UtcNow.Ticks;
            Interlocked.Exchange(ref lastActivityTicks, now);
            Interlocked.Exchange(ref _lastActivityTicks, now);
        }

        void ReportLost(string reason)
        {
            if (Interlocked.Exchange(ref linkLostRaised, 1) != 0) return;
            LinkLost?.Invoke(reason);
        }

        await using (connection)
        {
            _ = Task.Run(() => HostWatchdogAsync(
                () => new DateTime(Interlocked.Read(ref lastActivityTicks), DateTimeKind.Utc),
                ReportLost, ct), ct);

            await using var control = await connection.AcceptInboundStreamAsync(ct).ConfigureAwait(false);
            if (!await HandshakeAsHostAsync(control, ct).ConfigureAwait(false))
            {
                try { await control.WriteAsync(new[] { RoleReject }, ct).ConfigureAwait(false); } catch { }
                return;
            }

            while (!ct.IsCancellationRequested)
            {
                QuicStream stream;
                try { stream = await connection.AcceptInboundStreamAsync(ct).ConfigureAwait(false); }
                catch { return; }

                _ = Task.Run(async () =>
                {
                    try
                    {
                        await using (stream)
                        {
                            // 每条流的第一个字节说明这条流是干嘛的：心跳就地答一句就关，
                            // 带服务名的查表决定连本地哪个端口，其余的走默认端口
                            // （这个字节不转发，是隧道自己的开销）。
                            var kind = await ReadExactlyAsync(stream, 1, ct).ConfigureAwait(false);
                            if (kind.Length != 1) return;

                            if (kind[0] == ChanPing)
                            {
                                Touch();
                                await stream.WriteAsync(new[] { Pong }, ct).ConfigureAwait(false);
                                await stream.FlushAsync(ct).ConfigureAwait(false);
                                return;
                            }

                            var port = targetPort;
                            if (kind[0] == ChanRoute)
                            {
                                var service = await ReadServiceNameAsync(stream, ct).ConfigureAwait(false);
                                if (service is null) return;

                                if (services is null || !services.TryGetValue(service, out port))
                                {
                                    // 未登记的服务名：明确中止，别让对端在一条永远不会通的流上等超时。
                                    stream.Abort(QuicAbortDirection.Both, RouteNoSuchService);
                                    return;
                                }
                            }

                            using var tcp = new TcpClient();
                            await tcp.ConnectAsync(IPAddress.Loopback, port, ct).ConfigureAwait(false);
                            Touch();
                            await PumpAsync(stream, tcp.GetStream(), ct).ConfigureAwait(false);
                        }
                    }
                    catch { /* 对端断开、本机 MC 没开，都是正常的结束方式 */ }
                }, ct);
            }
        }
    }

    // ===== 加入者端循环 =====

    private async Task ProxyLoopAsync(TcpListener proxy, QuicConnection connection, CancellationToken ct, string? service)
    {
        // proxy 在 BindProxy 里已经 Start 过，这里不再重复启动。
        while (!ct.IsCancellationRequested)
        {
            TcpClient tcp;
            try { tcp = await proxy.AcceptTcpClientAsync(ct).ConfigureAwait(false); }
            catch { return; }

            _ = Task.Run(async () =>
            {
                try
                {
                    await using var stream = await connection.OpenOutboundStreamAsync(QuicStreamType.Bidirectional, ct)
                                                             .ConfigureAwait(false);

                    if (service is null)
                    {
                        // 默认服务：只发信道类型，房主按它自己的默认端口处理（老版本对端也懂这一种）
                        await stream.WriteAsync(new[] { ChanData }, ct).ConfigureAwait(false);
                    }
                    else
                    {
                        var name = Encoding.UTF8.GetBytes(service);
                        var head = new byte[2 + name.Length];
                        head[0] = ChanRoute;
                        head[1] = (byte)name.Length;
                        name.CopyTo(head, 2);
                        await stream.WriteAsync(head, ct).ConfigureAwait(false);
                    }

                    using (tcp)
                        await PumpAsync(stream, tcp.GetStream(), ct).ConfigureAwait(false);
                }
                catch { /* 客户端断开连接时会直接重置，属正常收尾 */ }
            }, ct);
        }
    }

    // ===== 保活 =====

    /// <summary>
    /// 加入者侧心跳：定期开一条流问一句，收不到回音就累计失败次数。
    /// 连续几次都收不到才算断 —— 单次丢包在 UDP 上太常见了，一次失败就报警会误报个不停。
    /// </summary>
    private async Task KeepAliveLoopAsync(QuicConnection connection, CancellationToken ct)
    {
        var misses = 0;
        while (!ct.IsCancellationRequested)
        {
            try { await Task.Delay(KeepAliveInterval, ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }

            try
            {
                await using (var stream = await connection.OpenOutboundStreamAsync(QuicStreamType.Bidirectional, ct)
                                                          .ConfigureAwait(false))
                {
                    await stream.WriteAsync(new[] { ChanPing }, ct).ConfigureAwait(false);

                    using var beat = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    beat.CancelAfter(KeepAliveTimeout);

                    var reply = await ReadExactlyAsync(stream, 1, beat.Token).ConfigureAwait(false);
                    if (reply.Length == 1 && reply[0] == Pong)
                    {
                        misses = 0;
                        NoteActivity();
                        continue;
                    }
                }
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                // 超时：算一次没回音，下面统一累计
            }
            catch
            {
                // 连接已经废了：同样按没回音处理
            }

            if (++misses < MissedBeatsBeforeLost) continue;

            ReportLinkLost($"已经 {misses} 次心跳没有回音（约 {(int)(KeepAliveInterval.TotalSeconds * misses)} 秒），链路断了");
            return;
        }
    }

    /// <summary>房主侧看门狗：只看「这条连接多久没动静」，不动手发包。没有数据在传时尤其需要它。</summary>
    /// <param name="lastActivity">读这条连接的最后活动时刻（每条连接各自独立）。</param>
    /// <param name="reportLost">只报一次断线：同一条连接的心跳超时与看门狗可能同时到。</param>
    private async Task HostWatchdogAsync(Func<DateTime> lastActivity, Action<string> reportLost, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { await Task.Delay(TimeSpan.FromSeconds(5), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }

            var silence = DateTime.UtcNow - lastActivity();
            if (silence < HostSilenceLimit) continue;

            reportLost($"超过 {(int)silence.TotalSeconds} 秒没收到对方任何数据，链路断了");
            return;
        }
    }

    private void NoteActivity() => Interlocked.Exchange(ref _lastActivityTicks, DateTime.UtcNow.Ticks);

    private void ReportLinkLost(string reason)
    {
        // 同一条链路只报一次：心跳超时和看门狗可能同时到，弹两次提示只会让人困惑
        if (Interlocked.Exchange(ref _linkLostRaised, 1) != 0) return;
        LinkLost?.Invoke(reason);
    }

    // ===== 转发 =====

    private static async Task PumpAsync(Stream a, Stream b, CancellationToken ct)
    {
        var ab = a.CopyToAsync(b, 81920, ct);
        var ba = b.CopyToAsync(a, 81920, ct);
        await Task.WhenAll(ab, ba).ConfigureAwait(false);
    }

    /// <summary>
    /// 绑定并**立即启动**一个本地代理端口。
    /// 不能沿用「先试探空闲、再真正监听」的写法：中枢会一口气开好几个代理端口，
    /// 试探与实际监听之间的窗口足以让两个代理挑中同一个端口，第二个就会在后台静默失败。
    /// </summary>
    private static TcpListener BindProxy(int preferred, out int port)
    {
        var start = preferred > 0 ? preferred : PreferredProxyPort;
        for (var i = 0; i < ProxyPortTries; i++)
        {
            var candidate = start + i;
            var listener = new TcpListener(IPAddress.Loopback, candidate);
            try
            {
                listener.Start();
                port = candidate;
                return listener;
            }
            catch (SocketException)
            {
                try { listener.Stop(); } catch { }
            }
        }
        throw new InvalidOperationException($"本机 {start} 附近的端口都被占用了");
    }

    // ===== 应用层身份认证 =====

    /// <summary>
    /// 服务端侧：先答对方的题，再出自己的题。任一步失败就断开。
    /// 这一步是必需的 —— 单单 QUIC 加密只保证「链路上没被偷看」，
    /// 不保证连上的是刚才交换过握手码的那个人（NAT 洞也可能被别人蹭到）。
    /// </summary>
    private async Task<bool> HandshakeAsHostAsync(Stream stream, CancellationToken ct)
    {
        var first = await ReadExactlyAsync(stream, 1, ct).ConfigureAwait(false);
        if (first.Length == 0 || first[0] != RoleClient) return false;

        var challenge = await ReadExactlyAsync(stream, 16, ct).ConfigureAwait(false);

        await stream.WriteAsync(Answer(challenge), ct).ConfigureAwait(false);          // 32 字节
        var mine = RandomNumberGenerator.GetBytes(16);
        await stream.WriteAsync(mine, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);

        var theirAnswer = await ReadExactlyAsync(stream, 32, ct).ConfigureAwait(false);
        if (!Verify(Answer(mine), theirAnswer)) return false;

        await stream.WriteAsync(new[] { RoleAccept }, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
        return true;
    }

    private async Task<bool> HandshakeAsClientAsync(Stream stream, CancellationToken ct)
    {
        var mine = RandomNumberGenerator.GetBytes(16);
        await stream.WriteAsync(new[] { RoleClient }, ct).ConfigureAwait(false);
        await stream.WriteAsync(mine, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);

        var theirAnswer = await ReadExactlyAsync(stream, 32, ct).ConfigureAwait(false);
        if (!Verify(Answer(mine), theirAnswer)) return false;

        var theirChallenge = await ReadExactlyAsync(stream, 16, ct).ConfigureAwait(false);
        await stream.WriteAsync(Answer(theirChallenge), ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);

        var verdict = await ReadExactlyAsync(stream, 1, ct).ConfigureAwait(false);
        return verdict.Length == 1 && verdict[0] == RoleAccept;
    }

    // 复用 Core 的实现：会话密钥的派生与挑战—应答必须两边完全一致
    private byte[] Answer(byte[] challenge) => P2PIdentity.Answer(_sessionSecret, challenge);

    private static bool Verify(byte[] expected, byte[] actual)
        => P2PIdentity.Verify(expected, actual);

    private static async Task<byte[]> ReadExactlyAsync(Stream stream, int count, CancellationToken ct)
    {
        var buffer = new byte[count];
        var read = 0;
        while (read < count)
        {
            var n = await stream.ReadAsync(buffer.AsMemory(read, count - read), ct).ConfigureAwait(false);
            if (n == 0) break;      // 对端单方面断开
            read += n;
        }
        return read == count ? buffer : buffer[..read];
    }

    /// <summary>
    /// 读「1 字节长度 + UTF-8 服务名」（<see cref="ChanRoute"/> 之后的那一段）。
    /// 长度非法或流提前结束返回 null，调用方据此直接关流。
    /// </summary>
    private static async Task<string?> ReadServiceNameAsync(Stream stream, CancellationToken ct)
    {
        var lenBuf = await ReadExactlyAsync(stream, 1, ct).ConfigureAwait(false);
        if (lenBuf.Length != 1) return null;

        var len = lenBuf[0];
        if (len == 0 || len > MaxServiceNameBytes) return null;

        var nameBuf = await ReadExactlyAsync(stream, len, ct).ConfigureAwait(false);
        if (nameBuf.Length != len) return null;

        return Encoding.UTF8.GetString(nameBuf);
    }

    // ===== 证书 =====

    /// <summary>
    /// 每次隧道都新造一张自签证书：QUIC 强制要求 TLS，而我们不要固定有效期长的证书落在磁盘上。
    /// 身份不由它证明（应用层认证负责），它只是「让 QUIC 肯握手」的入场券。
    /// </summary>
    private static X509Certificate2 CreateEphemeralCertificate()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=chert-p2p", key, HashAlgorithmName.SHA256);
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(6));
        // 过一遍 PFX：QUIC 需要「带私钥且可导出」的证书实例，CreateSelfSigned 的返回值常常拿不到 ECDsa 私钥句柄
        return new X509Certificate2(cert.Export(X509ContentType.Pfx), (string?)null, X509KeyStorageFlags.Exportable);
    }

    private void EnsureFresh()
    {
        Stop();
        Interlocked.Exchange(ref _lastActivityTicks, DateTime.UtcNow.Ticks);
        _linkLostRaised = 0;
    }

    /// <summary>
    /// 平台没有 QUIC 时，与其让底层抛一句「无法加载 DLL msquic」，
    /// 不如在这里给出按平台写好的原因（Linux 怎么装、macOS/Android 为什么不行）。
    /// </summary>
    private static void EnsureQuicAvailable()
    {
        if (PlatformSupport.QuicListenSupported) return;
        throw new PlatformNotSupportedException(
            $"当前平台无法启动 QUIC 监听。{PlatformSupport.QuicUnavailableReason}");
    }

    /// <summary>
    /// 发起方向的守卫。Android 能监听却连不出去，这一层必须单独拦，
    /// 否则用户会看到「监听没问题」却在连接时收到一句莫名其妙的 TypeInitializationException。
    /// </summary>
    private static void EnsureCanConnect()
    {
        if (PlatformSupport.QuicConnectSupported) return;
        throw new PlatformNotSupportedException(
            $"当前平台无法发起 QUIC 连接。{PlatformSupport.QuicConnectUnavailableReason}");
    }
}
