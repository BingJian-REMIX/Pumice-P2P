using Pumice.P2P;
using Pumice.P2P.Protocol;
using Xunit;

namespace Pumice.P2P.Tests;

/// <summary>生态级多服务表与能力路由契约测试（RLRS-Protocol v1.0 §3.2 / §3.3）。</summary>
public sealed class ServiceRegistryTests
{
    [Fact]
    public void 注册汇流服务与14项成员控制面()
    {
        var reg = new PumiceServiceRegistry();

        Assert.True(reg.TryRegister(RlrsServiceRoutes.ConvergenceService, 8920, out var e1));
        Assert.Equal("", e1);
        Assert.Equal("rlrs.brain", reg.Get("rlrs")?.AppId);

        foreach (var app in RlrsServiceRoutes.RegisteredApps)
            Assert.True(reg.TryRegister(RlrsServiceRoutes.ForApp(app), 8921, out var err), err);

        Assert.Equal(RlrsServiceRoutes.RegisteredApps.Count + 1, reg.Count);
        Assert.Equal(8920, reg.Resolve("rlrs"));
        Assert.Equal(8921, reg.Resolve("rlrs.basalt"));
    }

    [Theory]
    [InlineData("rlrs.cobalt")]
    [InlineData("rlrs.unknown")]
    [InlineData("mc")]
    public void 表外服务名拒绝注册并给出E_ROUTE_NOT_FOUND(string name)
    {
        var reg = new PumiceServiceRegistry();
        Assert.False(reg.TryRegister(name, 25565, out var error));
        Assert.Contains("E_ROUTE_NOT_FOUND", error);
        Assert.Null(reg.Resolve(name));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void 空服务名拒绝注册并给出E_INVALID_PARAMS(string name)
    {
        var reg = new PumiceServiceRegistry();
        Assert.False(reg.TryRegister(name, 25565, out var error));
        Assert.Contains("E_INVALID_PARAMS", error);
    }

    [Fact]
    public void 超过255字节的服务名拒绝注册()
    {
        var reg = new PumiceServiceRegistry();
        Assert.False(reg.TryRegister("xfer." + new string('a', 300), 9000, out var error));
        Assert.Contains("E_ROUTE_NOT_FOUND", error);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(65536)]
    public void 非法端口拒绝注册(int port)
    {
        var reg = new PumiceServiceRegistry();
        Assert.False(reg.TryRegister("rlrs.basalt", port, out var error));
        Assert.Contains("E_INVALID_PARAMS", error);
    }

    [Fact]
    public void 按次数据面服务按UUID归一并支持TTL过期回收()
    {
        var reg = new PumiceServiceRegistry();
        var id = Guid.NewGuid();
        string service = RlrsServiceRoutes.ForTransfer(id.ToString("B").ToUpperInvariant());

        Assert.Equal("xfer." + id.ToString("D"), service);
        Assert.True(reg.TryRegister(service, 9010, out var err, ttl: TimeSpan.FromMilliseconds(80)), err);
        Assert.Equal(9010, reg.Resolve(service));
        Assert.True(reg.Get(service)!.Dynamic);
        Assert.Empty(reg.BuildStaticSnapshot());

        // ResolveService 回调包含动态服务，可直接喂给 StartHostAsync
        Assert.Equal(9010, reg.ResolveService(service));

        Thread.Sleep(140);
        Assert.Null(reg.Resolve(service));
        Assert.Equal(0, reg.PruneExpired());
        Assert.Equal(0, reg.Count);
    }

    [Fact]
    public void 按次数据面服务缺省TTL与非法TTL()
    {
        var reg = new PumiceServiceRegistry();
        string service = RlrsServiceRoutes.ForTransfer(Guid.NewGuid());

        Assert.True(reg.TryRegister(service, 9011, out var err), err);
        Assert.NotNull(reg.Get(service)!.ExpiresAt);
        Assert.InRange(reg.Get(service)!.ExpiresAt!.Value - DateTimeOffset.UtcNow,
            TimeSpan.Zero, PumiceServiceRegistry.DefaultTransferTtl);

        Assert.False(reg.TryRegister(service, 9012, out var bad, ttl: TimeSpan.Zero));
        Assert.Contains("E_INVALID_PARAMS", bad);
    }

    [Fact]
    public void Owner归属保护防止覆盖与误注销()
    {
        var reg = new PumiceServiceRegistry();
        Assert.True(reg.TryRegister("rlrs.chert", 8921, out var err, owner: "chert.exe"), err);

        Assert.False(reg.TryRegister("rlrs.chert", 9999, out var overwrite, owner: "other.exe"));
        Assert.Contains("E_FORBIDDEN", overwrite);
        Assert.Equal(8921, reg.Resolve("rlrs.chert"));

        Assert.False(reg.TryRegister("rlrs.chert", 9999, out var noOwner));
        Assert.Contains("E_FORBIDDEN", noOwner);

        Assert.False(reg.TryUnregister("rlrs.chert", out var unreg, "other.exe"));
        Assert.Contains("E_FORBIDDEN", unreg);

        Assert.True(reg.TryRegister("rlrs.chert", 8922, out var renew, owner: "chert.exe"), renew);
        Assert.Equal(8922, reg.Resolve("rlrs.chert"));

        Assert.True(reg.TryUnregister("rlrs.chert", out var ok, "chert.exe"), ok);
        Assert.Null(reg.Resolve("rlrs.chert"));
        Assert.False(reg.TryUnregister("rlrs.chert", out var missing));
        Assert.Contains("E_NOT_FOUND", missing);
    }

    [Fact]
    public void 静态快照与动态回调职责分离()
    {
        var reg = new PumiceServiceRegistry();
        reg.TryRegister("rlrs", 8920, out _);
        reg.TryRegister("rlrs.basalt", 8925, out _);
        reg.TryRegister(RlrsServiceRoutes.ForTransfer(Guid.NewGuid()), 9010, out _);

        var snapshot = reg.BuildStaticSnapshot();
        Assert.Equal(2, snapshot.Count);
        Assert.Equal(8920, snapshot["rlrs"]);
        Assert.Equal(8925, snapshot["rlrs.basalt"]);
        Assert.Equal(3, reg.Snapshot().Count);
    }

    [Fact]
    public void 实时视图在线反映注册注销与过期()
    {
        var reg = new PumiceServiceRegistry();
        IReadOnlyDictionary<string, int> live = reg.LiveView;

        Assert.False(live.ContainsKey("rlrs.chert"));
        Assert.False(live.TryGetValue("rlrs.chert", out _));

        Assert.True(reg.TryRegister("rlrs.chert", 8921, out _));
        Assert.True(live.ContainsKey("rlrs.chert"));
        Assert.Equal(8921, live["rlrs.chert"]);
        Assert.Equal(8921, live.Single(kv => kv.Key == "rlrs.chert").Value);

        Assert.True(reg.TryUnregister("rlrs.chert", out _));
        Assert.False(live.ContainsKey("rlrs.chert"));
        Assert.False(live.TryGetValue("rlrs.chert", out _));
        Assert.Throws<KeyNotFoundException>(() => _ = live["rlrs.chert"]);

        string xfer = RlrsServiceRoutes.ForTransfer(Guid.NewGuid());
        Assert.True(reg.TryRegister(xfer, 9010, out _, ttl: TimeSpan.FromMilliseconds(30)));
        Assert.Equal(9010, live[xfer]);
        Thread.Sleep(60);
        Assert.False(live.TryGetValue(xfer, out _));
    }

    [Fact]
    public void 并发注册与解析线程安全()
    {
        var reg = new PumiceServiceRegistry();
        Parallel.For(0, 64, i =>
        {
            string name = RlrsServiceRoutes.ForTransfer(Guid.NewGuid());
            Assert.True(reg.TryRegister(name, 9000 + i, out _));
            Assert.Equal(9000 + i, reg.Resolve(name));
        });
        Assert.Equal(64, reg.Count);
        Assert.Equal(64, reg.Snapshot().Count);
    }
}
