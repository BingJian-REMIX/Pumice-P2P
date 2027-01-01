using System.Collections.Concurrent;
using System.Net;
using Pumice.P2P;
using Pumice.P2P.Discovery;
using Pumice.P2P.Protocol;

namespace Pumice.Daemon;

/// <summary>一条已建立的 P2P 链路的运行时记录。</summary>
public sealed record LinkRecord(
    string Id,
    bool IsHost,
    int ProxyPort,
    string PeerFingerprint,
    DateTimeOffset LinkedAtUtc)
{
    internal AutoLink Link { get; init; } = null!;
}

/// <summary>
/// 守护进程运行时状态：身份、生态级服务表、局域网发现与链路集合。
/// <para>严格限于链路层——不解析 RLRS-Protocol 的 JSON-RPC 信封、action 或权限。</para>
/// </summary>
public sealed class DaemonState : IDisposable
{
    public const string Version = "0.2.0";
    public const string ProtocolVersion = RlrsServiceRoutes.ProtocolVersion;

    private readonly object _gate = new();
    private readonly Dictionary<string, LinkRecord> _links = new(StringComparer.Ordinal);
    private readonly Dictionary<string, P2POffer> _offers = new(StringComparer.Ordinal);
    private readonly CancellationTokenSource _cts = new();

    public DaemonState(int udpPort, int targetPort, bool startDiscovery = true, string? label = null)
    {
        UdpPort = udpPort;
        TargetPort = targetPort;
        Label = label ?? "Pumice Daemon";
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
    public P2PIdentity Identity { get; }
    public byte[] MyNonce { get; }
    public PumiceServiceRegistry Services { get; }
    public LanDiscovery? Discovery { get; }
    public ConcurrentDictionary<string, DiscoveredPeer> Peers { get; } = new(StringComparer.Ordinal);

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
        DiscoveredPeer peer;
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

            peer = new DiscoveredPeer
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
            };
        }
        else if (!string.IsNullOrWhiteSpace(peerFingerprint))
        {
            if (!Peers.TryGetValue(peerFingerprint, out peer!))
                throw new KeyNotFoundException($"未发现指纹为 {peerFingerprint} 的局域网对端");
        }
        else
        {
            throw new ArgumentException("必须提供 code 或 peer_fingerprint");
        }

        var options = new AutoLinkOptions
        {
            LocalPort = UdpPort,
            TargetPort = TargetPort,
            Services = Services.BuildStaticSnapshot(),
            ResolveService = Services.ResolveService,
            PreferredProxyPort = preferredProxyPort,
        };

        var link = await AutoLinker.EstablishAsync(Identity, peer, MyNonce, options, _cts.Token)
            .ConfigureAwait(false);

        var record = new LinkRecord(
            Guid.NewGuid().ToString("D"),
            link.IsHost,
            link.ProxyPort,
            peer.Fingerprint,
            DateTimeOffset.UtcNow)
        {
            Link = link,
        };
        link.LinkLost += _ => RemoveLink(record.Id);

        lock (_gate) _links[record.Id] = record;
        return record;
    }

    public bool RemoveLink(string id)
    {
        LinkRecord? record;
        lock (_gate)
        {
            if (!_links.Remove(id, out record)) return false;
        }
        try { record.Link.Dispose(); } catch { }
        return true;
    }

    /// <summary>控制面 /v1/status 的响应体。</summary>
    public object Status()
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
            links = Links.Select(l => new
            {
                id = l.Id,
                is_host = l.IsHost,
                proxy_port = l.ProxyPort,
                peer_fingerprint = l.PeerFingerprint,
                peer_count = l.Link.PeerCount,
                linked_at = l.LinkedAtUtc.ToString("O"),
            }).ToArray(),
        };
    }

    public void Dispose()
    {
        _cts.Cancel();
        lock (_gate)
        {
            foreach (var record in _links.Values)
            {
                try { record.Link.Dispose(); } catch { }
            }
            _links.Clear();
            _offers.Clear();
        }
        try { Discovery?.DisposeAsync().AsTask().Wait(TimeSpan.FromSeconds(2)); } catch { }
        Identity.Dispose();
        _cts.Dispose();
    }
}
