using Xunit;

namespace Pumice.P2P.Tests;

/// <summary>
/// 角色判定是自动建连最容易出错的地方：两端各自判断，一旦结论不互补，
/// 就会「都监听」或「都去连」，表现为永远连不上 —— 而且日志上看不出任何异常。
/// </summary>
public class AutoLinkTests
{
    [Fact]
    public void BothCanConnect_RolesAreComplementary()
    {
        for (var i = 0; i < 32; i++)
        {
            using var a = P2PIdentity.TryCreate();
            using var b = P2PIdentity.TryCreate();
            Assert.NotNull(a);
            Assert.NotNull(b);

            var roleA = AutoLinker.DecideRole(a!.PublicKey, b!.PublicKey, iCanConnect: true, peerCanConnect: true);
            var roleB = AutoLinker.DecideRole(b!.PublicKey, a.PublicKey, iCanConnect: true, peerCanConnect: true);

            Assert.NotEqual(roleA, roleB);
        }
    }

    [Fact]
    public void OnlyOneCanConnect_TheIncapableOneHosts()
    {
        using var a = P2PIdentity.TryCreate();
        using var b = P2PIdentity.TryCreate();
        Assert.NotNull(a);
        Assert.NotNull(b);

        // A 能发起、B 不能（B 是 Android 那种情况）：B 必须监听，A 去连
        Assert.Equal(PeerRole.Join,
            AutoLinker.DecideRole(a!.PublicKey, b!.PublicKey, iCanConnect: true, peerCanConnect: false));
        Assert.Equal(PeerRole.Host,
            AutoLinker.DecideRole(b!.PublicKey, a.PublicKey, iCanConnect: false, peerCanConnect: true));
    }

    [Fact]
    public void NeitherCanConnect_IsImpossible()
    {
        using var a = P2PIdentity.TryCreate();
        using var b = P2PIdentity.TryCreate();
        Assert.NotNull(a);
        Assert.NotNull(b);

        Assert.Equal(PeerRole.Impossible,
            AutoLinker.DecideRole(a!.PublicKey, b!.PublicKey, iCanConnect: false, peerCanConnect: false));
    }

    [Fact]
    public void RoleDecision_IsSymmetricForEveryCapabilityCombination()
    {
        for (var i = 0; i < 16; i++)
        {
            using var a = P2PIdentity.TryCreate();
            using var b = P2PIdentity.TryCreate();
            Assert.NotNull(a);
            Assert.NotNull(b);

            foreach (var canA in new[] { true, false })
            {
                foreach (var canB in new[] { true, false })
                {
                    var roleA = AutoLinker.DecideRole(a!.PublicKey, b!.PublicKey, canA, canB);
                    var roleB = AutoLinker.DecideRole(b!.PublicKey, a.PublicKey, canB, canA);

                    if (canA || canB)
                    {
                        // 至少有一端能发起：必须恰好一端监听、另一端连接
                        Assert.NotEqual(roleA, roleB);
                        Assert.DoesNotContain(PeerRole.Impossible, new[] { roleA, roleB });
                    }
                    else
                    {
                        Assert.Equal(PeerRole.Impossible, roleA);
                        Assert.Equal(PeerRole.Impossible, roleB);
                    }
                }
            }
        }
    }
}
