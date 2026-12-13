using System.Net;

namespace Pumice.P2P.Discovery;

/// <summary>
/// 局域网里自动发现到的一台对端。字段足以**免去人工传握手码**：
/// 公钥来自它的 TXT 记录，候选地址由「收到响应的源 IP + SRV 端口」推导。
/// </summary>
public sealed class DiscoveredPeer
{
    /// <summary>对端 raw X25519 公钥（64 字节，u‖y）。</summary>
    public required byte[] PublicKey { get; init; }

    /// <summary>对端广播的 16 字节 nonce，用于派生会话密钥（顺序规则见 <see cref="DeriveSessionSecret"/>）。</summary>
    public required byte[] Nonce { get; init; }

    /// <summary>
    /// 候选地址。多网卡的对端会从多个源 IP 回应，这里全部保留，打洞时逐个试。
    /// </summary>
    public required IReadOnlyList<IPEndPoint> Candidates { get; init; }

    public string DeviceName { get; init; } = "";
    public string AppVersion { get; init; } = "";
    public string? Label { get; init; }

    /// <summary>对端能否当房主（监听）。Android 上为 true。</summary>
    public bool CanListen { get; init; }

    /// <summary>对端能否主动发起 QUIC 连接。Android 上为 false。</summary>
    public bool CanConnect { get; init; }

    public DateTime LastSeenUtc { get; init; }

    /// <summary>
    /// 公钥指纹，可直接显示给用户做人工核对。
    /// 按 32 字节 <c>u</c> 计算，与 <see cref="P2PIdentity.Fingerprint"/> 同一口径 ——
    /// 否则双方屏幕上显示的两个号码对不上，人工核对就失效了。
    /// </summary>
    public string Fingerprint
        => P2POffer.ComputeFingerprint(PublicKey.Length > 32 ? PublicKey.AsSpan(0, 32).ToArray() : PublicKey);

    /// <summary>
    /// 派生本链路的会话密钥。<c>salt = offerNonce ‖ answerNonce</c> 是顺序敏感的，
    /// 所以双方必须对「谁是 offer」得出同一个答案 —— 这里按<strong>公钥 u 的字节序</strong>决定，
    /// 与谁先发起、谁当房主都无关。
    /// <para>
    /// 不用 6 位数字指纹排序：它只有百万分之一的分辨率，且对 32 / 64 字节两种公钥长度
    /// 天然不一致（一边按 u、另一边按 u‖y），排序结果会两边同时成立。
    /// </para>
    /// </summary>
    /// <param name="identity">本机身份（持有私钥的一方）。</param>
    /// <param name="myNonce">本机广播出去的 nonce。</param>
    public byte[] DeriveSessionSecret(P2PIdentity identity, byte[] myNonce)
    {
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(myNonce);

        // 公钥可能是 64 字节 (u‖y) 或 32 字节 (u)，DH 只用 u，排序也只看 u
        var peerU = PublicKey.AsSpan(0, Math.Min(32, PublicKey.Length));
        var myU = identity.PublicKey.AsSpan(0, Math.Min(32, identity.PublicKey.Length));

        var iAmOffer = myU.SequenceCompareTo(peerU) < 0;
        return iAmOffer
            ? identity.DeriveSessionSecret(PublicKey, myNonce, Nonce)
            : identity.DeriveSessionSecret(PublicKey, Nonce, myNonce);
    }
}
