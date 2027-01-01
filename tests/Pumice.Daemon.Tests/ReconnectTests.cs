using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Pumice.Daemon;
using Pumice.P2P;
using Pumice.P2P.Discovery;
using Xunit;

namespace Pumice.Daemon.Tests;

/// <summary>
/// 断线自动重连与断线重挂：用可注入的建链工厂模拟链路建立/断开，
/// 不依赖真实 QUIC 网络，验证退避、服务表重挂、代理端口保持与控制面状态。
/// </summary>
public sealed class ReconnectTests
{
    private static DiscoveredPeer MakePeer(DaemonState state)
    {
        var peer = new DiscoveredPeer
        {
            PublicKey = state.Identity.PublicKey,
            Nonce = state.MyNonce,
            Candidates = [new IPEndPoint(IPAddress.Loopback, 47810)],
            DeviceName = "test-peer",
            CanListen = true,
            CanConnect = true,
            LastSeenUtc = DateTime.UtcNow,
        };
        state.Peers[peer.Fingerprint] = peer;
        return peer;
    }

    private static AutoLink MakeFakeLink(bool isHost, int proxyPort)
        => new(new P2PTunnel(RandomNumberGenerator.GetBytes(32)), isHost, proxyPort);

    private static async Task WaitForAsync(Func<bool> predicate, int timeoutMs = 4000)
    {
        var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (DateTime.UtcNow < deadline)
        {
            if (predicate()) return;
            await Task.Delay(20).ConfigureAwait(false);
        }
        Assert.True(predicate(), "等待条件超时");
    }

    private static ReconnectPolicy FastPolicy(int maxAttempts = 0)
        => new(true, TimeSpan.FromMilliseconds(20), TimeSpan.FromMilliseconds(80), maxAttempts);

    [Fact]
    public async Task 断线后自动重连并保持加入者代理端口()
    {
        using var state = new DaemonState(0, 25565, startDiscovery: false, reconnect: FastPolicy());
        var peer = MakePeer(state);
        var links = new List<AutoLink>();
        var reconnected = new TaskCompletionSource<LinkRecord>(TaskCreationOptions.RunContinuationsAsynchronously);

        state.LinkFactory = (_, opts, _) =>
        {
            var link = MakeFakeLink(isHost: false, proxyPort: opts.PreferredProxyPort == 0 ? 25570 : opts.PreferredProxyPort);
            lock (links) links.Add(link);
            return Task.FromResult(link);
        };
        state.LinkReconnected += r => reconnected.TrySetResult(r);

        var record = await state.LinkAsync(peerFingerprint: peer.Fingerprint);
        Assert.Equal(25570, record.ProxyPort);
        Assert.Equal("connected", record.ReconnectState);

        var first = record.Link;
        first.SimulateLinkLost("心跳超时");

        var done = await Task.WhenAny(reconnected.Task, Task.Delay(4000));
        Assert.Same(reconnected.Task, done);
        Assert.Equal("connected", record.ReconnectState);
        Assert.Equal(25570, record.ProxyPort);
        Assert.Equal(1, record.ReconnectAttempts);
        Assert.Null(record.LastReconnectError);
        Assert.NotNull(record.LastReconnectedAtUtc);
        Assert.NotSame(first, record.Link);
        Assert.Equal(2, links.Count);
    }

    [Fact]
    public async Task 断线重挂使用当前服务表和实时数据面回调()
    {
        using var state = new DaemonState(0, 25565, startDiscovery: false, reconnect: FastPolicy());
        var peer = MakePeer(state);
        var seenOptions = new List<AutoLinkOptions>();
        var reconnected = new TaskCompletionSource<LinkRecord>(TaskCreationOptions.RunContinuationsAsynchronously);

        state.LinkFactory = (_, opts, _) =>
        {
            lock (seenOptions) seenOptions.Add(opts);
            return Task.FromResult(MakeFakeLink(isHost: false, proxyPort: 25570));
        };
        state.LinkReconnected += r => reconnected.TrySetResult(r);

        var record = await state.LinkAsync(peerFingerprint: peer.Fingerprint);
        Assert.True(state.Services.TryRegister("rlrs.chert", 8921, out _));
        // 断线期间新增服务与按次数据面服务
        Assert.True(state.Services.TryRegister("rlrs.basalt", 8925, out _));
        Assert.True(state.Services.TryRegister("xfer.3a7b1e04-1f2c-4d5e-8a9b-0c1d2e3f4a5b", 9010, out _));

        record.Link.SimulateLinkLost("看门狗超时");
        Assert.Same(reconnected.Task, await Task.WhenAny(reconnected.Task, Task.Delay(4000)));

        AutoLinkOptions reconnectOpts;
        lock (seenOptions) reconnectOpts = seenOptions[^1];
        Assert.True(reconnectOpts.Services!.TryGetValue("rlrs.basalt", out int basaltPort));
        Assert.Equal(8925, basaltPort);
        Assert.True(reconnectOpts.Services.TryGetValue("rlrs.chert", out int chertPort));
        Assert.Equal(8921, chertPort);
        Assert.Equal(9010, reconnectOpts.ResolveService!("xfer.3a7b1e04-1f2c-4d5e-8a9b-0c1d2e3f4a5b"));
        Assert.Null(reconnectOpts.ResolveService("rlrs.cobalt"));

        // 服务表仍是活视图：重连后再注销，立刻不再命中
        Assert.True(state.Services.TryUnregister("rlrs.basalt", out _));
        Assert.False(reconnectOpts.Services.TryGetValue("rlrs.basalt", out _));
    }

    [Fact]
    public async Task 重连失败指数退避后成功并清除上次错误()
    {
        using var state = new DaemonState(0, 25565, startDiscovery: false, reconnect: FastPolicy());
        var peer = MakePeer(state);
        int attempts = 0;
        var reconnected = new TaskCompletionSource<LinkRecord>(TaskCreationOptions.RunContinuationsAsynchronously);

        state.LinkFactory = (_, _, _) =>
        {
            if (Interlocked.Increment(ref attempts) == 2)
                throw new IOException("对端还没起来");
            return Task.FromResult(MakeFakeLink(false, 25571));
        };
        state.LinkReconnected += r => reconnected.TrySetResult(r);

        var record = await state.LinkAsync(peerFingerprint: peer.Fingerprint);
        record.Link.SimulateLinkLost("链路断了");

        Assert.Same(reconnected.Task, await Task.WhenAny(reconnected.Task, Task.Delay(4000)));
        Assert.Equal(2, record.ReconnectAttempts);
        Assert.Equal("connected", record.ReconnectState);
        Assert.Null(record.LastReconnectError);
    }

    [Fact]
    public async Task 达到重试上限进入failed并可被控制面retry唤醒()
    {
        using var state = new DaemonState(0, 25565, startDiscovery: false, reconnect: FastPolicy(maxAttempts: 1));
        var peer = MakePeer(state);
        int attempts = 0;
        var failed = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var reconnected = new TaskCompletionSource<LinkRecord>(TaskCreationOptions.RunContinuationsAsynchronously);

        state.LinkFactory = (_, _, _) =>
        {
            // 首次建链成功；断线后的第 1 次重连失败（触发 failed），手动 retry 后成功
            if (Interlocked.Increment(ref attempts) == 2)
                throw new IOException("对端离线");
            return Task.FromResult(MakeFakeLink(false, 25572));
        };
        state.LinkReconnectFailed += (_, error) => failed.TrySetResult(error);
        state.LinkReconnected += r => reconnected.TrySetResult(r);

        var record = await state.LinkAsync(peerFingerprint: peer.Fingerprint);
        record.Link.SimulateLinkLost("链路断了");

        Assert.Same(failed.Task, await Task.WhenAny(failed.Task, Task.Delay(4000)));
        Assert.Equal("failed", record.ReconnectState);
        Assert.Equal(1, record.ReconnectAttempts);
        Assert.Contains("对端离线", record.LastReconnectError);

        Assert.True(state.RetryLink(record.Id));
        Assert.Same(reconnected.Task, await Task.WhenAny(reconnected.Task, Task.Delay(4000)));
        Assert.Equal("connected", record.ReconnectState);
        Assert.Equal(3, attempts);
    }

    [Fact]
    public async Task 关闭自动重连时断线直接移除链路()
    {
        var policy = new ReconnectPolicy(Enabled: false);
        using var state = new DaemonState(0, 25565, startDiscovery: false, reconnect: policy);
        var peer = MakePeer(state);
        int attempts = 0;

        state.LinkFactory = (_, _, _) =>
        {
            Interlocked.Increment(ref attempts);
            return Task.FromResult(MakeFakeLink(false, 25573));
        };

        var record = await state.LinkAsync(peerFingerprint: peer.Fingerprint);
        record.Link.SimulateLinkLost("链路断了");
        await WaitForAsync(() => state.Links.Count == 0);
        Assert.Equal(1, attempts);
    }

    [Fact]
    public async Task 手动删除链路取消正在进行的重连()
    {
        using var state = new DaemonState(0, 25565, startDiscovery: false,
            reconnect: new ReconnectPolicy(true, TimeSpan.FromMilliseconds(300), TimeSpan.FromSeconds(1)));
        var peer = MakePeer(state);
        int attempts = 0;

        state.LinkFactory = (_, _, _) =>
        {
            Interlocked.Increment(ref attempts);
            return Task.FromResult(MakeFakeLink(false, 25574));
        };

        var record = await state.LinkAsync(peerFingerprint: peer.Fingerprint);
        record.Link.SimulateLinkLost("链路断了");
        Assert.Equal("reconnecting", record.ReconnectState);
        Assert.True(state.RemoveLink(record.Id));
        await Task.Delay(500);
        Assert.Equal(1, attempts);
        Assert.Empty(state.Links);
    }

    [Fact]
    public async Task 控制面暴露重连策略与链路重连状态()
    {
        using var state = new DaemonState(0, 25565, startDiscovery: false, reconnect: FastPolicy());
        using var server = new LoopbackHttpServer(IPAddress.Loopback, 0,
            new DaemonControlPlane(state, () => { }).Handle);
        using var client = new HttpClient();
        string root = $"http://127.0.0.1:{server.Port}";

        var peer = MakePeer(state);
        state.LinkFactory = (_, _, _) => Task.FromResult(MakeFakeLink(false, 25575));
        var record = await state.LinkAsync(peerFingerprint: peer.Fingerprint);

        using var status = JsonDocument.Parse(await client.GetStringAsync(root + "/v1/status"));
        var reconnect = status.RootElement.GetProperty("reconnect");
        Assert.True(reconnect.GetProperty("enabled").GetBoolean());
        Assert.Equal(20, reconnect.GetProperty("base_delay_ms").GetInt32());
        var linkDto = status.RootElement.GetProperty("links")[0].GetProperty("reconnect");
        Assert.Equal("connected", linkDto.GetProperty("state").GetString());

        record.Link.SimulateLinkLost("链路断了");
        await WaitForAsync(() => record.ReconnectState == "connected" && record.ReconnectAttempts >= 1);

        using var linksDoc = JsonDocument.Parse(await client.GetStringAsync(root + "/v1/links"));
        var after = linksDoc.RootElement.GetProperty("links")[0].GetProperty("reconnect");
        Assert.Equal("connected", after.GetProperty("state").GetString());
        Assert.Equal(1, after.GetProperty("attempts").GetInt32());
        Assert.True(string.IsNullOrEmpty(after.GetProperty("last_error").GetString()));
    }
}
