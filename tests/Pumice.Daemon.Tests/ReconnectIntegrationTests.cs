using System.Net;
using System.Net.Sockets;
using System.Text;
using Pumice.Daemon;
using Pumice.P2P;
using Xunit;

namespace Pumice.Daemon.Tests;

/// <summary>
/// 真实 QUIC 回环集成验证：断线后端口能释放/重绑、加入者代理端口保持、
/// 且断线期间新增的生态服务在重连后自动重挂并可路由。
/// </summary>
public sealed class ReconnectIntegrationTests
{
    [Fact]
    public async Task 真实QUIC链路断线重连后服务表自动重挂()
    {
        if (!P2PTunnel.IsSupported || !P2PTunnel.CanConnect) return;

        await using var defaultBackend = new EchoBackend("srv");
        await using var basaltBackend = new EchoBackend("basalt");
        var policy = new ReconnectPolicy(true, TimeSpan.FromMilliseconds(300), TimeSpan.FromSeconds(2),
            ConnectTimeout: TimeSpan.FromSeconds(1));

        // AutoLinker 按公钥 u 决定谁当房主（与谁生成握手码无关）：
        // 让 alpha 的 u 更小，确保 alpha 是房主、beta 是加入者，两端都有 DaemonState 链路记录。
        DaemonState alpha, beta;
        while (true)
        {
            alpha = new DaemonState(P2PTunnel.PickFreeUdpPort(48300), defaultBackend.Port,
                startDiscovery: false, reconnect: policy);
            beta = new DaemonState(P2PTunnel.PickFreeUdpPort(48500), defaultBackend.Port,
                startDiscovery: false, reconnect: policy);
            if (alpha.Identity.PublicKey.AsSpan(0, 32).SequenceCompareTo(beta.Identity.PublicKey.AsSpan(0, 32)) < 0)
                break;
            alpha.Dispose();
            beta.Dispose();
        }
        using var _alpha = alpha;
        using var _beta = beta;

        var offer = await alpha.CreateOfferAsync();
        var answer = await beta.CreateAnswerAsync(offer);
        // 两端都要调 LinkAsync：房主据此启动 QUIC 监听，加入者据此发起连接
        var alphaTask = alpha.LinkAsync(code: answer.Encode());
        var betaRecord = await beta.LinkAsync(code: offer.Encode());
        var alphaRecord = await alphaTask;
        Assert.False(betaRecord.IsHost);
        Assert.True(alphaRecord.IsHost);

        var hostState = alpha;
        var joinState = beta;
        var hostRecord = alphaRecord;
        var joinRecord = betaRecord;
        int proxyPort = joinRecord.ProxyPort;
        Assert.True(proxyPort > 0);

        await WaitForAsync(() => hostRecord.Link.PeerCount >= 1, 8000);
        Assert.Equal("srv:hello", await RoundTripAsync(proxyPort, "hello"));

        // 断线前在房主注册生态服务，并在加入者挂具名代理（rlrs.basalt）
        Assert.True(hostState.Services.TryRegister("rlrs.basalt", basaltBackend.Port, out var err), err);
        int basaltProxy = joinState.AddServiceProxy(joinRecord.Id, "rlrs.basalt");
        Assert.Equal("basalt:route", await RoundTripAsync(basaltProxy, "route"));
        Assert.Equal(basaltProxy, joinState.AddServiceProxy(joinRecord.Id, "rlrs.basalt")); // 幂等返回同端口

        var reconnected = new TaskCompletionSource<LinkRecord>(TaskCreationOptions.RunContinuationsAsynchronously);
        joinState.LinkReconnected += r => reconnected.TrySetResult(r);
        joinRecord.Link.SimulateLinkLost("集成测试模拟断线");

        Assert.Same(reconnected.Task, await Task.WhenAny(reconnected.Task, Task.Delay(15000)));
        await WaitForAsync(() => hostRecord.Link.PeerCount >= 1, 8000);
        Assert.Equal("connected", joinRecord.ReconnectState);
        Assert.Equal(proxyPort, joinRecord.ProxyPort);

        Assert.Equal("srv:again", await RoundTripAsync(proxyPort, "again"));
        // 重连后具名服务代理按原端口自动重挂，客户端无需改连接地址
        Assert.Equal("basalt:after-reconnect", await RoundTripAsync(basaltProxy, "after-reconnect"));
    }

    private static async Task WaitForAsync(Func<bool> predicate, int timeoutMs)
    {
        var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        Exception? last = null;
        while (DateTime.UtcNow < deadline)
        {
            if (predicate()) return;
            try { await Task.Delay(30); } catch (Exception ex) { last = ex; }
        }
        Assert.True(predicate(), "等待条件超时" + (last is null ? "" : "：" + last.Message));
    }

    private static async Task<string> RoundTripAsync(int port, string text)
    {
        var deadline = DateTime.UtcNow.AddSeconds(6);
        Exception? last = null;
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                using var client = new TcpClient();
                using var cts = new CancellationTokenSource(3000);
                await client.ConnectAsync(IPAddress.Loopback, port, cts.Token);
                var stream = client.GetStream();
                await stream.WriteAsync(Encoding.UTF8.GetBytes(text), cts.Token);
                await stream.FlushAsync(cts.Token);
                var buf = new byte[256];
                int n = await stream.ReadAsync(buf, cts.Token);
                Assert.True(n > 0, "后端没有回显");
                return Encoding.UTF8.GetString(buf, 0, n);
            }
            catch (Exception ex) { last = ex; await Task.Delay(60); }
        }
        throw new IOException($"端口 {port} 往返失败：{last?.Message}", last);
    }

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
                    catch { }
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
