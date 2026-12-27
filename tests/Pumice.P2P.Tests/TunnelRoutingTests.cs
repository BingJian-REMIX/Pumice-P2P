using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Xunit;

namespace Pumice.P2P.Tests;

/// <summary>
/// 流级服务路由：房主注册多个具名服务，加入者按名字各开一个本地代理端口，
/// 验证同一条 QUIC 连接能把不同流送到不同后端。
/// 中枢就是靠这个用一个 UDP 端口承载整个软件生态，而不是每个软件开一条隧道。
/// </summary>
public class TunnelRoutingTests
{
    [Fact]
    public async Task NamedService_RoutesStreamToItsOwnBackend()
    {
        // 没有 MsQuic 后端的平台（macOS）或不能发起的平台（Android）跳过：
        // 这条用例需要真实 QUIC 连接，两端缺一不可。
        if (!P2PTunnel.IsSupported || !P2PTunnel.CanConnect) return;

        await using var alpha = new EchoBackend("alpha");
        await using var beta = new EchoBackend("beta");
        await using var fallback = new EchoBackend("default");

        var secret = RandomNumberGenerator.GetBytes(32);
        var hostUdp = P2PTunnel.PickFreeUdpPort(47000);
        var joinUdp = P2PTunnel.PickFreeUdpPort(47100);

        using var host = new P2PTunnel(secret);
        await host.StartHostAsync(hostUdp, fallback.Port, services: new Dictionary<string, int>
        {
            ["alpha"] = alpha.Port,
            ["beta"] = beta.Port
        });

        using var join = new P2PTunnel(secret);
        var defaultProxy = await join.ConnectAsync(joinUdp, new IPEndPoint(IPAddress.Loopback, hostUdp), 0);

        var alphaProxy = join.AddServiceProxy("alpha", 0);
        var betaProxy = join.AddServiceProxy("beta", 0);

        // 三个代理端口必须互不相同，否则下面的断言会串台
        Assert.Equal(3, new[] { defaultProxy, alphaProxy, betaProxy }.Distinct().Count());

        Assert.Equal("alpha:ping", await RoundTripAsync(alphaProxy, "ping"));
        Assert.Equal("beta:ping", await RoundTripAsync(betaProxy, "ping"));
        Assert.Equal("default:ping", await RoundTripAsync(defaultProxy, "ping"));
    }

    [Fact]
    public async Task UnknownService_IsRejectedInsteadOfFallingBackToDefault()
    {
        if (!P2PTunnel.IsSupported || !P2PTunnel.CanConnect) return;

        await using var only = new EchoBackend("only");

        var secret = RandomNumberGenerator.GetBytes(32);
        var hostUdp = P2PTunnel.PickFreeUdpPort(47200);
        var joinUdp = P2PTunnel.PickFreeUdpPort(47300);

        using var host = new P2PTunnel(secret);
        await host.StartHostAsync(hostUdp, only.Port);

        using var join = new P2PTunnel(secret);
        await join.ConnectAsync(joinUdp, new IPEndPoint(IPAddress.Loopback, hostUdp), 0);

        // 房主没注册任何服务名，此时带名字的流必须被拒，
        // 而不是悄悄落到默认端口上 —— 否则一个写错的服务名会连到完全不相干的后端。
        var proxy = join.AddServiceProxy("does-not-exist", 0);

        // 被拒的表现按平台不同：Windows 上读操作直接抛异常，Linux 上表现为 EOF（读回 0 字节）。
        // 所以不能断言「一定抛异常」，只断言那条唯一的硬事实：拿不到默认后端的回包。
        string? reply = null;
        var ex = await Record.ExceptionAsync(async () => reply = await RoundTripAsync(proxy, "ping"));

        if (ex is null)
            Assert.True(string.IsNullOrEmpty(reply), $"未登记的服务名居然拿到了回包：{reply}");
    }

    [Fact]
    public async Task DynamicResolver_RoutesTransferDataStreams()
    {
        if (!P2PTunnel.IsSupported || !P2PTunnel.CanConnect) return;

        await using var alpha = new EchoBackend("alpha");
        await using var transfer = new EchoBackend("xfer");
        await using var fallback = new EchoBackend("default");

        var secret = RandomNumberGenerator.GetBytes(32);
        var hostUdp = P2PTunnel.PickFreeUdpPort(47400);
        var joinUdp = P2PTunnel.PickFreeUdpPort(47500);

        // RLRS-Protocol §3.3：数据面服务名 xfer.<transfer_id> 是按次创建的，
        // 不可能在启动时全部写进静态服务表，必须走解析回调。
        var transferId = Guid.NewGuid();
        var transferService = Pumice.P2P.Protocol.RlrsServiceRoutes.ForTransfer(transferId);

        using var host = new P2PTunnel(secret);
        await host.StartHostAsync(hostUdp, fallback.Port,
            services: new Dictionary<string, int> { ["rlrs.chert"] = alpha.Port },
            resolveService: name => name == transferService ? transfer.Port : null);

        using var join = new P2PTunnel(secret);
        await join.ConnectAsync(joinUdp, new IPEndPoint(IPAddress.Loopback, hostUdp), 0);

        var controlProxy = join.AddServiceProxy("rlrs.chert", 0);
        var transferProxy = join.AddServiceProxy(transferService, 0);

        Assert.Equal("alpha:ping", await RoundTripAsync(controlProxy, "ping"));
        Assert.Equal("xfer:chunk", await RoundTripAsync(transferProxy, "chunk"));

        // 解析回调返回 null 的名字同样必须被拒，且不能落到默认后端
        var rejectedProxy = join.AddServiceProxy(Pumice.P2P.Protocol.RlrsServiceRoutes.ForTransfer(Guid.NewGuid()), 0);
        string? reply = null;
        var ex = await Record.ExceptionAsync(async () => reply = await RoundTripAsync(rejectedProxy, "ping"));
        if (ex is null) Assert.True(string.IsNullOrEmpty(reply), $"未登记的数据面服务居然拿到了回包：{reply}");
    }

    [Fact]
    public async Task MaxLengthServiceName_RoutesToBackend()
    {
        if (!P2PTunnel.IsSupported || !P2PTunnel.CanConnect) return;

        await using var longNameBackend = new EchoBackend("len255");
        await using var fallback = new EchoBackend("default");

        // SPEC §3.2：服务名上限 255 字节 UTF-8，1 字节长度前缀刚好覆盖
        var name255 = new string('a', P2PTunnel.MaxServiceNameBytes);

        var secret = RandomNumberGenerator.GetBytes(32);
        var hostUdp = P2PTunnel.PickFreeUdpPort(47600);
        var joinUdp = P2PTunnel.PickFreeUdpPort(47700);

        using var host = new P2PTunnel(secret);
        await host.StartHostAsync(hostUdp, fallback.Port, services: new Dictionary<string, int> { [name255] = longNameBackend.Port });

        using var join = new P2PTunnel(secret);
        await join.ConnectAsync(joinUdp, new IPEndPoint(IPAddress.Loopback, hostUdp), 0);

        var proxy = join.AddServiceProxy(name255, 0);
        Assert.Equal("len255:ping", await RoundTripAsync(proxy, "ping"));
    }

    // ===== 辅助 =====

    private static async Task<string> RoundTripAsync(int port, string text)
    {
        using var client = await ConnectWithRetryAsync(port);
        var stream = client.GetStream();

        await stream.WriteAsync(Encoding.UTF8.GetBytes(text));
        await stream.FlushAsync();

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var buffer = new byte[256];
        var n = await stream.ReadAsync(buffer, timeout.Token);
        return Encoding.UTF8.GetString(buffer, 0, n);
    }

    private static async Task<TcpClient> ConnectWithRetryAsync(int port)
    {
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (true)
        {
            var client = new TcpClient();
            try
            {
                await client.ConnectAsync(IPAddress.Loopback, port);
                return client;
            }
            catch when (DateTime.UtcNow < deadline)
            {
                client.Dispose();
                await Task.Delay(50);
            }
        }
    }

    /// <summary>回显后端：把收到的内容原样返回，前面加上自己的标记，便于断言流被送到了哪个后端。</summary>
    private sealed class EchoBackend : IAsyncDisposable
    {
        private readonly string _tag;
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;

        public EchoBackend(string tag)
        {
            _tag = tag;
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _loop = Task.Run(AcceptLoopAsync);
        }

        public int Port { get; }

        private async Task AcceptLoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient client;
                try { client = await _listener.AcceptTcpClientAsync(_cts.Token); }
                catch { return; }

                _ = Task.Run(async () =>
                {
                    try
                    {
                        using (client)
                        {
                            var stream = client.GetStream();
                            var buffer = new byte[256];
                            int n;
                            while ((n = await stream.ReadAsync(buffer, _cts.Token)) > 0)
                            {
                                var reply = Encoding.UTF8.GetBytes(_tag + ":" + Encoding.UTF8.GetString(buffer, 0, n));
                                await stream.WriteAsync(reply, _cts.Token);
                            }
                        }
                    }
                    catch { /* 隧道被拆时流会直接断，属正常收尾 */ }
                });
            }
        }

        public async ValueTask DisposeAsync()
        {
            await _cts.CancelAsync();
            _listener.Stop();
            try { await _loop; } catch { }
            _cts.Dispose();
        }
    }
}
