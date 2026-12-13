using System.Diagnostics;
using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Xunit;

// 这几条用例需要真实 QUIC 连接，运行时由 IsSupported / CanConnect 守卫并在不支持的平台直接返回。
// 编译期分析器看不懂那种守卫，所以这里显式压掉 CA1416 —— 库自身的平台判定在 PlatformSupport 里。
#pragma warning disable CA1416

namespace Pumice.P2P.Tests;

/// <summary>
/// 隧道的故障路径：连上来不说话、只关一半、以及主动停止时会不会把自己拖住。
/// 这三条都不是正常流程，但恰恰是它们决定了「用久了会不会莫名其妙连不上」。
/// </summary>
public class TunnelResilienceTests
{
    [Fact]
    public async Task SilentPeer_IsDisconnectedAfterHandshakeTimeout()
    {
        // 需要真实 QUIC 两端：一端监听、一端发起。
        if (!P2PTunnel.IsSupported || !P2PTunnel.CanConnect) return;

        await using var backend = new EchoBackend("ok");

        var secret = RandomNumberGenerator.GetBytes(32);
        var hostUdp = P2PTunnel.PickFreeUdpPort(47400);

        // 把时限调短，否则这条用例要等 10 秒
        using var host = new P2PTunnel(secret) { HandshakeTimeout = TimeSpan.FromMilliseconds(700) };

        // 房主放弃这条连接时会报 LinkLost —— 这就是「主动断开」的外部可见信号
        var lost = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        host.LinkLost += reason => lost.TrySetResult(reason);

        await host.StartHostAsync(hostUdp, backend.Port);

        // 连上来却一句话不说：公网扫描器、或对端在握手途中卡死，都是这个样子
        await using var silent = await QuicConnection.ConnectAsync(new QuicClientConnectionOptions
        {
            RemoteEndPoint = new IPEndPoint(IPAddress.Loopback, hostUdp),
            DefaultCloseErrorCode = 0,
            DefaultStreamErrorCode = 0,
            ClientAuthenticationOptions = new SslClientAuthenticationOptions
            {
                ApplicationProtocols = [new SslApplicationProtocol(P2PTunnel.Alpn)],
                RemoteCertificateValidationCallback = (_, _, _, _) => true
            }
        });

        // 房主必须主动把它断掉，而不是留着一条永远不动的连接
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var reason = await lost.Task.WaitAsync(cts.Token);
        Assert.Contains("秒", reason);

        // 而且房主自己不能被拖垮 —— 后续正常连接照旧可用
        var joinUdp = P2PTunnel.PickFreeUdpPort(47500);
        using var join = new P2PTunnel(secret);
        var proxy = await join.ConnectAsync(joinUdp, new IPEndPoint(IPAddress.Loopback, hostUdp), 0);

        Assert.Equal("ok:hello", await RoundTripAsync(proxy, "hello"));
    }

    [Fact]
    public async Task HalfClose_ClientShutdownSend_StillReceivesFullResponse()
    {
        // 客户端只关写端、继续等响应是 HTTP 一类协议的常见用法。
        // 只要「读完了」没有传过隧道，后端就会一直等，用户看到的现象是响应永远不来。
        if (!P2PTunnel.IsSupported || !P2PTunnel.CanConnect) return;

        await using var backend = new HalfCloseBackend("part1", "part2");

        var secret = RandomNumberGenerator.GetBytes(32);
        var hostUdp = P2PTunnel.PickFreeUdpPort(47600);
        var joinUdp = P2PTunnel.PickFreeUdpPort(47700);

        using var host = new P2PTunnel(secret);
        await host.StartHostAsync(hostUdp, backend.Port);

        using var join = new P2PTunnel(secret);
        var proxy = await join.ConnectAsync(joinUdp, new IPEndPoint(IPAddress.Loopback, hostUdp), 0);

        using var client = await ConnectWithRetryAsync(proxy);
        var stream = client.GetStream();

        await stream.WriteAsync(Encoding.UTF8.GetBytes("req"));
        await stream.FlushAsync();
        client.Client.Shutdown(SocketShutdown.Send);      // 半关：不再发，但仍然要读

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var received = new StringBuilder();
        var buffer = new byte[128];
        while (!received.ToString().Contains("part2"))
        {
            var n = await stream.ReadAsync(buffer, timeout.Token);
            if (n == 0) break;
            received.Append(Encoding.UTF8.GetString(buffer, 0, n));
        }

        Assert.Contains("part1", received.ToString());
        Assert.Contains("part2", received.ToString());
    }

    [Fact]
    public async Task Stop_ReturnsImmediately_EvenWithLiveTransfer()
    {
        if (!P2PTunnel.IsSupported || !P2PTunnel.CanConnect) return;

        await using var backend = new EchoBackend("ok");

        var secret = RandomNumberGenerator.GetBytes(32);
        var hostUdp = P2PTunnel.PickFreeUdpPort(47800);
        var joinUdp = P2PTunnel.PickFreeUdpPort(47900);

        using var host = new P2PTunnel(secret);
        await host.StartHostAsync(hostUdp, backend.Port);

        using var join = new P2PTunnel(secret);
        var proxy = await join.ConnectAsync(joinUdp, new IPEndPoint(IPAddress.Loopback, hostUdp), 0);

        // 制造一条确实在动的连接：Stop 才有东西要拆
        using var client = await ConnectWithRetryAsync(proxy);
        await client.GetStream().WriteAsync(Encoding.UTF8.GetBytes("warmup"));
        var warm = await client.GetStream().ReadAsync(new byte[64]);
        Assert.True(warm > 0);

        // Stop 是从 UI 线程调的：原先要同步等两次 300 毫秒，界面会明显顿一下
        var sw = Stopwatch.StartNew();
        join.Stop();
        sw.Stop();

        Assert.True(sw.ElapsedMilliseconds < 300,
            $"Stop 阻塞了 {sw.ElapsedMilliseconds} ms，不应在调用线程上等待网络收尾");
    }

    [Fact]
    public async Task Host_AnnouncesPeerConnected_OnlyAfterRealConnection()
    {
        // StartHostAsync 返回时只是「在监听」，链路并不存在。
        // 没有这个可观测点，中枢界面只能一直显示「等待连接」，连上了也看不出来。
        if (!P2PTunnel.IsSupported || !P2PTunnel.CanConnect) return;

        await using var backend = new EchoBackend("ok");

        var secret = RandomNumberGenerator.GetBytes(32);
        var hostUdp = P2PTunnel.PickFreeUdpPort(48000);
        var joinUdp = P2PTunnel.PickFreeUdpPort(48100);

        using var host = new P2PTunnel(secret);
        var connected = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        host.PeerConnected += address => connected.TrySetResult(address);

        await host.StartHostAsync(hostUdp, backend.Port);
        Assert.Equal(0, host.PeerCount);          // 已经在监听，但还没有人连进来

        using var join = new P2PTunnel(secret);
        var proxy = await join.ConnectAsync(joinUdp, new IPEndPoint(IPAddress.Loopback, hostUdp), 0);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var address = await connected.Task.WaitAsync(cts.Token);
        Assert.False(string.IsNullOrWhiteSpace(address));
        Assert.Equal(1, host.PeerCount);

        // 「已连接」不能只是报个数字：随后真的能通数据
        Assert.Equal("ok:x", await RoundTripAsync(proxy, "x"));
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

    /// <summary>回显后端：收到什么回什么，前缀标记用于确认流去了哪里。</summary>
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

    /// <summary>
    /// 先回第一段，然后**等着读到 EOF** 再回第二段。
    /// 这样只要「客户端半关」没有传到后端，它就会永远卡在第一次读，第二段发不出来 ——
    /// 正是我们要钉住的那个缺陷。
    /// </summary>
    private sealed class HalfCloseBackend : IAsyncDisposable
    {
        private readonly string _first;
        private readonly string _second;
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;

        public HalfCloseBackend(string first, string second)
        {
            _first = first;
            _second = second;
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

                            var n = await stream.ReadAsync(buffer, _cts.Token);
                            if (n == 0) return;

                            await stream.WriteAsync(Encoding.UTF8.GetBytes(_first), _cts.Token);
                            await stream.FlushAsync(_cts.Token);

                            // 一直读到 EOF：这就是「客户端不再发了」的唯一可靠信号
                            while (await stream.ReadAsync(buffer, _cts.Token) > 0) { }

                            await stream.WriteAsync(Encoding.UTF8.GetBytes(_second), _cts.Token);
                            await stream.FlushAsync(_cts.Token);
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
