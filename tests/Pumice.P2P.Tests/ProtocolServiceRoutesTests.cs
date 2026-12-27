using Pumice.P2P.Protocol;
using Xunit;

namespace Pumice.P2P.Tests;

/// <summary>
/// RLRS-Protocol v1.0 §3.2 / §3.3 的服务名约定：控制面 <c>rlrs</c> / <c>rlrs.&lt;slug&gt;</c>，
/// 数据面 <c>xfer.&lt;transfer_id&gt;</c>。这些测试不需要真实 QUIC，纯校验拼法与边界。
/// </summary>
public class ProtocolServiceRoutesTests
{
    [Theory]
    [InlineData("rlrs.chert", "rlrs.chert")]
    [InlineData("chert", "rlrs.chert")]
    [InlineData("rlrs.brain", "rlrs.brain")]
    public void ForApp_NormalizesToRlrsPrefixedName(string input, string expected)
    {
        Assert.Equal(expected, RlrsServiceRoutes.ForApp(input));
    }

    [Theory]
    [InlineData("")]
    [InlineData("rlrs.")]
    [InlineData("rlrs.Chert")]
    [InlineData("rlrs.chert.extra")]
    [InlineData("cobalt")]
    [InlineData("rlrs.1chert")]
    public void ForApp_RejectsMalformedNames(string input)
    {
        Assert.ThrowsAny<ArgumentException>(() => RlrsServiceRoutes.ForApp(input));
    }

    [Fact]
    public void ForTransfer_UsesLowercaseDFormat_AndRoundTrips()
    {
        var id = Guid.NewGuid();
        var name = RlrsServiceRoutes.ForTransfer(id);

        Assert.StartsWith("xfer.", name);
        Assert.Equal("xfer." + id.ToString("D"), name);
        Assert.True(RlrsServiceRoutes.TryParseTransferService(name, out var parsed));
        Assert.Equal(id, parsed);

        // 大小写不同也归一成同一个名字，避免拼出两条服务名
        Assert.Equal(name, RlrsServiceRoutes.ForTransfer(id.ToString("D").ToUpperInvariant()));
    }

    [Theory]
    [InlineData("xfer.not-a-uuid")]
    [InlineData("xfer.")]
    [InlineData("rlrs.chert")]
    [InlineData("alpha")]
    public void TryParseTransferService_RejectsNonTransferNames(string name)
    {
        Assert.False(RlrsServiceRoutes.TryParseTransferService(name, out _));
    }

    [Fact]
    public void ServiceNameLimit_Is255Utf8Bytes()
    {
        // 纯 ASCII：255 字节合法，256 字节非法
        Assert.True(RlrsServiceRoutes.IsValidServiceName(new string('a', 255)));
        Assert.False(RlrsServiceRoutes.IsValidServiceName(new string('a', 256)));

        // 多字节字符按字节数计：85 个汉字 = 255 字节合法，86 个 = 258 字节非法
        Assert.True(RlrsServiceRoutes.IsValidServiceName(new string('燧', 85)));
        Assert.False(RlrsServiceRoutes.IsValidServiceName(new string('燧', 86)));

        Assert.False(RlrsServiceRoutes.IsValidServiceName(null));
        Assert.False(RlrsServiceRoutes.IsValidServiceName(""));
    }

    [Fact]
    public void Tunnel_EnforcesTheSame255ByteLimitWhenAddingProxy()
    {
        var secret = new byte[32];
        using var tunnel = new P2PTunnel(secret);

        // 超长：在参数校验阶段就被拒
        Assert.ThrowsAny<ArgumentException>(() => tunnel.AddServiceProxy(new string('a', 256)));

        // 255 字节：通过长度校验，因隧道未连接停在状态检查上
        Assert.Throws<InvalidOperationException>(() => tunnel.AddServiceProxy(new string('a', 255)));
    }

    [Fact]
    public void AbortCode_MatchesProtocolRouteNotFound()
    {
        // SPEC §3.2 / §4.4：未登记服务的 QUIC 中止码固定 0x5003 → E_ROUTE_NOT_FOUND
        Assert.Equal(0x5003, P2PTunnel.AbortRouteNotFound);
        Assert.Equal(255, P2PTunnel.MaxServiceNameBytes);
    }
}
