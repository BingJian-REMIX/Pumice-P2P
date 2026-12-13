using System.Net;
using Pumice.P2P.Discovery;
using Xunit;

namespace Pumice.P2P.Tests;

/// <summary>
/// 自动发现的会话密钥派生。<c>salt = offerNonce ‖ answerNonce</c> 是顺序敏感的，
/// 两边一旦对「谁是 offer」有分歧，就会连得上、但认证失败 —— 是最难查的一类故障。
/// </summary>
public class DiscoveryHandshakeTests
{
    [Fact]
    public void SessionSecret_IsIdenticalOnBothSides()
    {
        using var a = P2PIdentity.TryCreate();
        using var b = P2PIdentity.TryCreate();
        Assert.NotNull(a);
        Assert.NotNull(b);

        var nonceA = P2PIdentity.NewNonce();
        var nonceB = P2PIdentity.NewNonce();

        var fromA = Peer(b!.PublicKey, nonceB).DeriveSessionSecret(a!, nonceA);
        var fromB = Peer(a!.PublicKey, nonceA).DeriveSessionSecret(b!, nonceB);

        Assert.Equal(fromA, fromB);
    }

    [Fact]
    public void SessionSecret_MatchesManualOfferFlow()
    {
        // 人工贴码时 offer/answer 由角色决定，自动发现时由公钥序决定。
        // 两种流程算出的密钥必须相同，否则同一对设备「扫码能连、自动发现连不上」。
        using var a = P2PIdentity.TryCreate();
        using var b = P2PIdentity.TryCreate();
        Assert.NotNull(a);
        Assert.NotNull(b);

        var nonceA = P2PIdentity.NewNonce();
        var nonceB = P2PIdentity.NewNonce();

        var aIsOffer = a!.PublicKey.AsSpan(0, 32).SequenceCompareTo(b!.PublicKey.AsSpan(0, 32)) < 0;
        var (offerNonce, answerNonce) = aIsOffer ? (nonceA, nonceB) : (nonceB, nonceA);

        var manual = a.DeriveSessionSecret(b.PublicKey, offerNonce, answerNonce);
        var discovered = Peer(b.PublicKey, nonceB).DeriveSessionSecret(a, nonceA);

        Assert.Equal(manual, discovered);
    }

    [Fact]
    public void SessionSecret_ChangesWithNonce()
    {
        using var a = P2PIdentity.TryCreate();
        using var b = P2PIdentity.TryCreate();
        Assert.NotNull(a);
        Assert.NotNull(b);

        var nonceA = P2PIdentity.NewNonce();

        var first = Peer(b!.PublicKey, P2PIdentity.NewNonce()).DeriveSessionSecret(a!, nonceA);
        var second = Peer(b.PublicKey, P2PIdentity.NewNonce()).DeriveSessionSecret(a!, nonceA);

        Assert.NotEqual(first, second);
    }

    private static DiscoveredPeer Peer(byte[] publicKey, byte[] nonce) => new()
    {
        PublicKey = publicKey,
        Nonce = nonce,
        Candidates = Array.Empty<IPEndPoint>(),
        CanListen = true,
        CanConnect = true
    };
}
