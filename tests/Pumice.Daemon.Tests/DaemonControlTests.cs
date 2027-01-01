using System.Net;
using System.Text;
using System.Text.Json;
using Pumice.Daemon;
using Pumice.P2P;
using Xunit;

namespace Pumice.Daemon.Tests;

/// <summary>Pumice 守护进程本机控制面 HTTP 契约测试（不依赖 mDNS / QUIC 建链）。</summary>
public sealed class DaemonControlTests : IDisposable
{
    private readonly DaemonState _state;
    private readonly LoopbackHttpServer _server;
    private readonly HttpClient _client;
    private readonly ManualResetEventSlim _shutdown = new();

    public DaemonControlTests()
    {
        _state = new DaemonState(0, 25565, startDiscovery: false);
        _server = new LoopbackHttpServer(IPAddress.Loopback, 0,
            new DaemonControlPlane(_state, () => _shutdown.Set()).Handle);
        _client = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
    }

    private string Root => $"http://127.0.0.1:{_server.Port}";

    private async Task<(HttpStatusCode Code, string Body)> GetAsync(string path)
    {
        using var resp = await _client.GetAsync(Root + path);
        return (resp.StatusCode, await resp.Content.ReadAsStringAsync());
    }

    private async Task<(HttpStatusCode Code, string Body)> SendAsync(string method, string path, string body)
    {
        using var req = new HttpRequestMessage(new HttpMethod(method), Root + path)
        {
            Content = new StringContent(body, Encoding.UTF8, "application/json"),
        };
        using var resp = await _client.SendAsync(req);
        return (resp.StatusCode, await resp.Content.ReadAsStringAsync());
    }

    public void Dispose()
    {
        _client.Dispose();
        _server.Dispose();
        _state.Dispose();
        _shutdown.Dispose();
    }

    [Fact]
    public void 控制面拒绝非回环绑定()
        => Assert.Throws<ArgumentException>(() =>
            new LoopbackHttpServer(IPAddress.Any, 0, _ => ControlResponse.Ok(new { })));

    [Fact]
    public async Task Status_声明版本协议版本与链路能力位()
    {
        var (code, body) = await GetAsync("/v1/status");
        Assert.Equal(HttpStatusCode.OK, code);
        using var doc = JsonDocument.Parse(body);
        var r = doc.RootElement;
        Assert.Equal(DaemonState.Version, r.GetProperty("version").GetString());
        Assert.Equal("1.0", r.GetProperty("protocol_version").GetString());
        Assert.Equal(_state.Identity.Fingerprint, r.GetProperty("identity_fingerprint").GetString());
        Assert.True(r.GetProperty("link").TryGetProperty("can_initiate_quic", out _));
        Assert.True(r.GetProperty("link").TryGetProperty("can_host_quic", out _));
        Assert.False(r.GetProperty("discovery").GetProperty("enabled").GetBoolean());
    }

    [Fact]
    public async Task 服务表注册查询注销完整闭环()
    {
        var (regCode, regBody) = await SendAsync("POST", "/v1/services",
            """{"name":"rlrs.basalt","port":8925,"owner":"basalt.exe"}""");
        Assert.Equal(HttpStatusCode.Created, regCode);
        Assert.Contains("8925", regBody);

        var (_, listBody) = await GetAsync("/v1/services");
        Assert.Contains("rlrs.basalt", listBody);
        Assert.Equal(8925, _state.Services.Resolve("rlrs.basalt"));

        var (noOwnerCode, noOwnerBody) = await SendAsync("DELETE", "/v1/services/rlrs.basalt", "{}");
        Assert.Equal(HttpStatusCode.Forbidden, noOwnerCode);
        Assert.Contains("E_FORBIDDEN", noOwnerBody);

        var (delCode, delBody) = await SendAsync("DELETE", "/v1/services/rlrs.basalt", """{"owner":"basalt.exe"}""");
        Assert.True(delCode == HttpStatusCode.OK, $"DELETE 返回 {delCode}: {delBody}");
        Assert.Contains("\"ok\":true", delBody);
        Assert.Null(_state.Services.Resolve("rlrs.basalt"));
    }

    [Fact]
    public async Task 表外服务与Owner不匹配返回规范错误码()
    {
        var (badCode, badBody) = await SendAsync("POST", "/v1/services",
            """{"name":"rlrs.cobalt","port":1234}""");
        Assert.Equal(HttpStatusCode.BadRequest, badCode);
        Assert.Contains("E_ROUTE_NOT_FOUND", badBody);

        await SendAsync("POST", "/v1/services", """{"name":"rlrs.chert","port":8921,"owner":"chert.exe"}""");
        var (_, forbidden) = await SendAsync("POST", "/v1/services/unregister",
            """{"name":"rlrs.chert","owner":"other.exe"}""");
        Assert.Contains("E_FORBIDDEN", forbidden);
        Assert.Equal(8921, _state.Services.Resolve("rlrs.chert"));
    }

    [Fact]
    public async Task Offer与Answer生成可解析的CHERT2握手码()
    {
        var (code, body) = await SendAsync("POST", "/v1/offer", """{"label":"Pumice 测试"}""");
        Assert.Equal(HttpStatusCode.Created, code);
        using var doc = JsonDocument.Parse(body);
        string offerCode = doc.RootElement.GetProperty("code").GetString()!;
        Assert.StartsWith(P2POffer.Prefix, offerCode, StringComparison.OrdinalIgnoreCase);
        Assert.True(P2POffer.TryDecode(offerCode, out var offer, out var err), err);
        Assert.Equal(P2POfferKind.Offer, offer!.Kind);
        Assert.Equal(P2POffer.ComputeFingerprint(_state.Identity.PublicKey), offer.Fingerprint);

        var (ansCode, ansBody) = await SendAsync("POST", "/v1/answer",
            JsonSerializer.Serialize(new { code = offerCode }));
        Assert.Equal(HttpStatusCode.Created, ansCode);
        using var ansDoc = JsonDocument.Parse(ansBody);
        string answerCode = ansDoc.RootElement.GetProperty("code").GetString()!;
        Assert.True(P2POffer.TryDecode(answerCode, out var answer, out var ansErr), ansErr);
        Assert.Equal(P2POfferKind.Answer, answer!.Kind);
    }

    [Fact]
    public async Task 未知路由与非法建链参数返回规范错误()
    {
        var (notFound, body) = await GetAsync("/v1/nonexistent");
        Assert.Equal(HttpStatusCode.NotFound, notFound);
        Assert.Contains("E_ROUTE_NOT_FOUND", body);

        var (badLink, badBody) = await SendAsync("POST", "/v1/links", """{"code":"CHERT2:broken"}""");
        Assert.Equal(HttpStatusCode.BadRequest, badLink);
        Assert.Contains("E_INVALID_PARAMS", badBody);
    }

    [Fact]
    public async Task 中文请求体按UTF8字节数精确读取()
    {
        var (code, body) = await SendAsync("POST", "/v1/offer", """{"label":"中文标签-测试"}""");
        Assert.Equal(HttpStatusCode.Created, code);
        using var doc = JsonDocument.Parse(body);
        string offerCode = doc.RootElement.GetProperty("code").GetString()!;
        Assert.True(P2POffer.TryDecode(offerCode, out var offer, out _));
        Assert.Equal("中文标签-测试", offer!.Label);
    }

    [Fact]
    public async Task Shutdown触发优雅退出信号()
    {
        var (code, body) = await SendAsync("POST", "/v1/shutdown", "{}");
        Assert.Equal(HttpStatusCode.OK, code);
        Assert.Contains("\"shutting_down\":true", body);
        Assert.True(_shutdown.Wait(TimeSpan.FromSeconds(2)));
    }
}
