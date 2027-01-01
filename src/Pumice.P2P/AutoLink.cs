using System.Net;
using Pumice.P2P.Discovery;

namespace Pumice.P2P;

/// <summary>本端在这条链路上要扮演的角色。</summary>
public enum PeerRole
{
    /// <summary>当房主：监听 QUIC，等对方连进来。</summary>
    Host,

    /// <summary>当加入者：主动发起 QUIC 连接。</summary>
    Join,

    /// <summary>两端都不能发起连接（例如两台 Android），这条路走不通。</summary>
    Impossible
}

/// <summary>自动建连的参数。</summary>
public sealed class AutoLinkOptions
{
    /// <summary>本机 UDP 端口，必须与发现通告的端口一致，否则对端算出的候选地址会落空。</summary>
    public required int LocalPort { get; init; }

    /// <summary>房主侧：流没有声明服务时转发到本机哪个端口。</summary>
    public int TargetPort { get; init; } = 25565;

    /// <summary>房主侧：服务名 → 本机端口。</summary>
    public IReadOnlyDictionary<string, int>? Services { get; init; }

    /// <summary>
    /// 房主侧：服务名解析回调（静态 <see cref="Services"/> 查不到时再问它）。
    /// 用于 RLRS-Protocol §3.3 按次创建的数据面服务 <c>xfer.&lt;transfer_id&gt;</c>。
    /// </summary>
    public Func<string, int?>? ResolveService { get; init; }

    /// <summary>加入者侧：本地代理端口（0 表示从 25565 附近顺延挑）。</summary>
    public int PreferredProxyPort { get; init; }

    /// <summary>加入者侧：单个候选地址的 QUIC 连接超时。</summary>
    public TimeSpan ConnectTimeout { get; init; } = P2PTunnel.DefaultConnectTimeout;

    /// <summary>上一次成功的对端地址；重连时优先试它，避免从已失效的候选开始逐个超时。</summary>
    public IPEndPoint? PreferredEndpoint { get; init; }
}

/// <summary>
/// 一条已建立的自动链路。持有隧道，交给调用方读代理端口或事件。
/// </summary>
public sealed class AutoLink : IDisposable
{
    private readonly P2PTunnel _tunnel;

    internal AutoLink(P2PTunnel tunnel, bool isHost, int proxyPort, IPEndPoint? remoteEndPoint = null)
    {
        _tunnel = tunnel;
        IsHost = isHost;
        ProxyPort = proxyPort;
        RemoteEndPoint = remoteEndPoint;
    }

    /// <summary>本端是不是房主。房主侧没有本地代理端口（它不向外连）。</summary>
    public bool IsHost { get; }

    /// <summary>加入者侧：本机监听出来的代理端口，连它即等于连对端。房主侧为 0。</summary>
    public int ProxyPort { get; }

    public P2PTunnel Tunnel => _tunnel;

    /// <summary>链路断开（心跳静默超时）。</summary>
    public event Action<string>? LinkLost
    {
        add => _tunnel.LinkLost += value;
        remove => _tunnel.LinkLost -= value;
    }

    /// <summary>
    /// 房主侧：一台设备连上来了（参数是它的地址）。加入者侧不会触发。
    /// <see cref="AutoLinker.EstablishAsync"/> 对房主是「开始等」就返回的，
    /// 界面要靠这个事件才能从「等待连接」切到「已连接」。
    /// </summary>
    public event Action<string>? PeerConnected
    {
        add => _tunnel.PeerConnected += value;
        remove => _tunnel.PeerConnected -= value;
    }

    /// <summary>某个本地代理端口停止工作（服务名，原因）。整条链路仍然正常。</summary>
    public event Action<string, string>? ProxyStopped
    {
        add => _tunnel.ProxyStopped += value;
        remove => _tunnel.ProxyStopped -= value;
    }

    /// <summary>加入者侧：本次连上的对端地址（供重连时优先复用）；房主侧为 null。</summary>
    public IPEndPoint? RemoteEndPoint { get; }

    /// <summary>当前连着的设备数；房主侧是多台，加入者侧是 0 或 1。</summary>
    public int PeerCount => _tunnel.PeerCount;

    public void Dispose() => _tunnel.Dispose();

    /// <summary>仅供测试模拟断线。</summary>
    internal void SimulateLinkLost(string reason) => _tunnel.SimulateLinkLost(reason);
}

/// <summary>
/// 把「发现」直接接成「可用的隧道」：派生密钥、判定角色、建连，一步到位。
/// <para>
/// 角色判定的核心约束是 Android 只能当房主 —— 所以不能假定「谁主动谁就是加入者」，
/// 必须按双方的能力协商，且两端得出的结论必须互补（一端 Host、另一端 Join）。
/// </para>
/// </summary>
public static class AutoLinker
{
    /// <summary>
    /// 与 <paramref name="peer"/> 建立隧道。局域网内同网段时无需打洞，QUIC 自己就会在 NAT 上开口。
    /// </summary>
    /// <exception cref="PlatformNotSupportedException">两端都不能发起连接。</exception>
    /// <exception cref="IOException">所有候选地址都连不上。</exception>
    public static async Task<AutoLink> EstablishAsync(
        P2PIdentity identity, DiscoveredPeer peer, byte[] myNonce, AutoLinkOptions options,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(myNonce);
        ArgumentNullException.ThrowIfNull(options);

        var secret = peer.DeriveSessionSecret(identity, myNonce);
        var role = DecideRole(identity.PublicKey, peer.PublicKey, P2PTunnel.CanConnect, peer.CanConnect);

        if (role == PeerRole.Impossible)
            throw new PlatformNotSupportedException(
                $"两端都无法发起 QUIC 连接（本机 {PlatformSupport.QuicConnectUnavailableReason}），" +
                "这种组合无法建立隧道（本库不提供中继）。");

        if (role == PeerRole.Host)
        {
            var host = new P2PTunnel(secret);
            try
            {
                await host.StartHostAsync(options.LocalPort, options.TargetPort, ct, options.Services,
                                          options.ResolveService)
                          .ConfigureAwait(false);
                return new AutoLink(host, isHost: true, proxyPort: 0);
            }
            catch
            {
                host.Dispose();
                throw;
            }
        }

        // 加入者：候选逐个试。每次都用新实例，避免上一条失败连接的残留状态影响下一次。
        var candidates = options.PreferredEndpoint is { } preferred
            ? new[] { preferred }.Concat(peer.Candidates.Where(c => !c.Equals(preferred))).ToArray()
            : peer.Candidates;

        Exception? last = null;
        foreach (var candidate in candidates)
        {
            var join = new P2PTunnel(secret) { ConnectTimeout = options.ConnectTimeout };
            try
            {
                var port = await join.ConnectAsync(options.LocalPort, candidate, options.PreferredProxyPort, ct)
                                     .ConfigureAwait(false);
                return new AutoLink(join, isHost: false, proxyPort: port, remoteEndPoint: candidate);
            }
            catch (OperationCanceledException)
            {
                join.Dispose();
                throw;
            }
            catch (Exception ex)
            {
                last = ex;
                join.Dispose();
                // Stop() 不等待 UDP 套节字异步收尾；候选间留一点空隙，避免下一个候选撞上未释放的本地端口
                try { await Task.Delay(40, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { throw; }
            }
        }

        throw new IOException($"所有候选地址都连不上（{peer.Candidates.Count} 个）", last);
    }

    /// <summary>
    /// 判定本端角色。两端各自调用，结论必须互补 —— 否则双方都监听、或都去连，永远握不上手。
    /// <para>
    /// 规则：谁不能发起就谁监听；两端都能发起时，公钥 <c>u</c> 小的当房主（与谁先发起无关）。
    /// </para>
    /// </summary>
    public static PeerRole DecideRole(byte[] myPublicKey, byte[] peerPublicKey, bool iCanConnect, bool peerCanConnect)
    {
        if (!peerCanConnect) return iCanConnect ? PeerRole.Join : PeerRole.Impossible;
        if (!iCanConnect) return PeerRole.Host;

        var myU = myPublicKey.AsSpan(0, Math.Min(32, myPublicKey.Length));
        var peerU = peerPublicKey.AsSpan(0, Math.Min(32, peerPublicKey.Length));
        return myU.SequenceCompareTo(peerU) < 0 ? PeerRole.Host : PeerRole.Join;
    }
}
