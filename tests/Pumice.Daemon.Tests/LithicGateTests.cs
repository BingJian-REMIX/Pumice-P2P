using System.Net;
using System.Text;
using System.Text.Json;
using Lithic.Client;
using Lithic.Client.Auth;
using Pumice.Daemon;
using Pumice.P2P;
using Rlrs.Protocol;
using Xunit;

namespace Pumice.Daemon.Tests;

/// <summary>
/// 控制面可选 Lithic 令牌门测试：用 Lithic.Client 的 <see cref="LithicTokenAuthority"/>
/// 签发 Ed25519 令牌，守护进程以 <see cref="LithicTokenAuthority.ForVerifier"/> 离线验签。
/// </summary>
public sealed class LithicGateTests
{
    /// <summary>每个用例独立的签发者（Lithic 侧）与验签配置（Pumice 侧）。</summary>
    private sealed class Issuer
    {
        public byte[] Seed { get; }
        public LithicTokenAuthority Authority { get; }

        public Issuer()
        {
            (Seed, _) = Ed25519Helper.GenerateKeyPair();
            Authority = new LithicTokenAuthority(Seed);
        }

        public string Issue(string appId, TimeSpan? lifetime = null)
            => Authority.IssueToken(new AuthToken(
                appId,
                Guid.NewGuid().ToString(),
                new[] { "cobble.clipboard.set" },
                AccessLevel.L1,
                DateTimeOffset.UtcNow.Add(lifetime ?? TimeSpan.FromMinutes(5)).ToUnixTimeSeconds(),
                Guid.NewGuid().ToString("N")));
    }

    private sealed class Harness : IDisposable
    {
        private readonly DaemonState _state;
        private readonly LoopbackHttpServer _server;
        private readonly HttpClient _client = new() { Timeout = TimeSpan.FromSeconds(10) };

        public int ShutdownCount { get; private set; }

        public Harness(LithicTokenGate? gate)
        {
            _state = new DaemonState(0, 25565, startDiscovery: false);
            _server = new LoopbackHttpServer(IPAddress.Loopback, 0,
                new DaemonControlPlane(_state, () => ShutdownCount++, gate).Handle);
        }

        public string Root => $"http://127.0.0.1:{_server.Port}";

        public async Task<(HttpStatusCode Code, string Body)> GetAsync(string path)
        {
            using var resp = await _client.GetAsync(Root + path);
            return (resp.StatusCode, await resp.Content.ReadAsStringAsync());
        }

        public async Task<(HttpStatusCode Code, string Body)> SendAsync(
            string method, string path, string body, string? token = null, string? rawAuth = null)
        {
            using var req = new HttpRequestMessage(new HttpMethod(method), Root + path);
            if (method != "GET")
                req.Content = new StringContent(body, Encoding.UTF8, "application/json");
            if (rawAuth is not null) req.Headers.TryAddWithoutValidation("Authorization", rawAuth);
            else if (token is not null) req.Headers.TryAddWithoutValidation("Authorization", "Bearer " + token);
            using var resp = await _client.SendAsync(req);
            return (resp.StatusCode, await resp.Content.ReadAsStringAsync());
        }

        public void Dispose()
        {
            _client.Dispose();
            _server.Dispose();
            _state.Dispose();
        }
    }

    private static LithicTokenGate GateFor(Issuer issuer, params string[] allowedApps)
        => LithicTokenGate.FromDigest(Ed25519Helper.EncodePublicDigest(issuer.Authority.IssuerPublicKey), allowedApps);

    [Fact]
    public async Task 未启用门时默认开放且status为loopback_open()
    {
        using var h = new Harness(null);

        var (code, body) = await h.GetAsync("/v1/status");
        Assert.Equal(HttpStatusCode.OK, code);
        using var doc = JsonDocument.Parse(body);
        var auth = doc.RootElement.GetProperty("auth");
        Assert.Equal(LithicTokenGate.OpenMode, auth.GetProperty("mode").GetString());
        Assert.False(auth.GetProperty("require_token").GetBoolean());

        // 不带任何令牌也能注册
        var (regCode, regBody) = await h.SendAsync("POST", "/v1/services", """{"name":"rlrs.chert","port":8930}""");
        Assert.Equal(HttpStatusCode.Created, regCode);
        Assert.Contains("\"ok\":true", regBody);
    }

    [Fact]
    public async Task 启用门后status暴露lithic模式与签发者信息()
    {
        var issuer = new Issuer();
        using var h = new Harness(GateFor(issuer, AppIds.Chert));

        var (code, body) = await h.GetAsync("/v1/status");
        Assert.Equal(HttpStatusCode.OK, code);
        using var doc = JsonDocument.Parse(body);
        var auth = doc.RootElement.GetProperty("auth");
        Assert.Equal(LithicTokenGate.LithicMode, auth.GetProperty("mode").GetString());
        Assert.True(auth.GetProperty("require_token").GetBoolean());
        Assert.Equal(issuer.Authority.PublicDigest, auth.GetProperty("issuer_public_digest").GetString());
        Assert.Equal(issuer.Authority.Fingerprint, auth.GetProperty("issuer_fingerprint").GetString());
        Assert.Contains(AppIds.Chert,
            auth.GetProperty("allowed_apps").EnumerateArray().Select(e => e.GetString()));
    }

    [Fact]
    public async Task 读端点无需令牌()
    {
        var issuer = new Issuer();
        using var h = new Harness(GateFor(issuer, AppIds.Chert));

        foreach (string path in new[] { "/v1/status", "/v1/services", "/v1/links", "/v1/peers" })
        {
            var (code, _) = await h.GetAsync(path);
            Assert.Equal(HttpStatusCode.OK, code);
        }
    }

    [Fact]
    public async Task 写操作缺令牌返回401_E_AUTH_REQUIRED_且不执行()
    {
        var issuer = new Issuer();
        using var h = new Harness(GateFor(issuer, AppIds.Chert));

        var (code, body) = await h.SendAsync("POST", "/v1/services", """{"name":"rlrs.chert","port":8930}""");
        Assert.Equal(HttpStatusCode.Unauthorized, code);
        Assert.Contains(ErrorCodes.AuthRequired, body);

        var (offerCode, offerBody) = await h.SendAsync("POST", "/v1/offer", "{}");
        Assert.Equal(HttpStatusCode.Unauthorized, offerCode);
        Assert.Contains(ErrorCodes.AuthRequired, offerBody);

        var (delCode, _) = await h.SendAsync("DELETE", "/v1/services/rlrs.chert", "{}");
        Assert.Equal(HttpStatusCode.Unauthorized, delCode);

        var (shutdownCode, _) = await h.SendAsync("POST", "/v1/shutdown", "{}");
        Assert.Equal(HttpStatusCode.Unauthorized, shutdownCode);
        Assert.Equal(0, h.ShutdownCount);
    }

    [Fact]
    public async Task Authorization头格式错误返回401()
    {
        var issuer = new Issuer();
        using var h = new Harness(GateFor(issuer, AppIds.Chert));
        string token = issuer.Issue(AppIds.Chert);

        var (basicCode, basicBody) = await h.SendAsync("POST", "/v1/services",
            """{"name":"rlrs.chert","port":8930}""", rawAuth: "Basic dXNlcjpwYXNz");
        Assert.Equal(HttpStatusCode.Unauthorized, basicCode);
        Assert.Contains(ErrorCodes.AuthRequired, basicBody);

        var (bearerOnlyCode, bearerOnlyBody) = await h.SendAsync("POST", "/v1/services",
            """{"name":"rlrs.chert","port":8930}""", rawAuth: "Bearer ");
        Assert.Equal(HttpStatusCode.Unauthorized, bearerOnlyCode);
        Assert.Contains(ErrorCodes.AuthRequired, bearerOnlyBody);

        // 直接放裸令牌（无 Bearer 前缀）同样拒绝
        var (bareCode, bareBody) = await h.SendAsync("POST", "/v1/services",
            """{"name":"rlrs.chert","port":8930}""", rawAuth: token);
        Assert.Equal(HttpStatusCode.Unauthorized, bareCode);
        Assert.Contains(ErrorCodes.AuthRequired, bareBody);
    }

    [Fact]
    public async Task 有效Ed25519令牌放行写操作()
    {
        var issuer = new Issuer();
        using var h = new Harness(GateFor(issuer, AppIds.Chert));
        string token = issuer.Issue(AppIds.Chert);

        var (code, body) = await h.SendAsync("POST", "/v1/services",
            """{"name":"rlrs.chert","port":8930,"owner":"chert.exe"}""", token);
        Assert.Equal(HttpStatusCode.Created, code);
        Assert.Contains("\"ok\":true", body);
        Assert.Contains("8930", body);

        // 注册真的生效
        var (svcCode, svcBody) = await h.GetAsync("/v1/services");
        Assert.Equal(HttpStatusCode.OK, svcCode);
        Assert.Contains("rlrs.chert", svcBody);
    }

    [Fact]
    public async Task 篡改令牌返回401_E_AUTH_FAILED()
    {
        var issuer = new Issuer();
        using var h = new Harness(GateFor(issuer, AppIds.Chert));
        string token = issuer.Issue(AppIds.Chert);
        string tampered = (token[0] == 'A' ? 'B' : 'A') + token[1..];

        var (code, body) = await h.SendAsync("POST", "/v1/services",
            """{"name":"rlrs.chert","port":8930}""", tampered);
        Assert.Equal(HttpStatusCode.Unauthorized, code);
        Assert.Contains(ErrorCodes.AuthFailed, body);
    }

    [Fact]
    public async Task 过期令牌返回401_E_AUTH_FAILED()
    {
        var issuer = new Issuer();
        using var h = new Harness(GateFor(issuer, AppIds.Chert));
        string expired = issuer.Issue(AppIds.Chert, TimeSpan.FromMinutes(-5));

        var (code, body) = await h.SendAsync("POST", "/v1/services",
            """{"name":"rlrs.chert","port":8930}""", expired);
        Assert.Equal(HttpStatusCode.Unauthorized, code);
        Assert.Contains(ErrorCodes.AuthFailed, body);
    }

    [Fact]
    public async Task 其他签发者的令牌返回401_E_AUTH_FAILED()
    {
        var issuer = new Issuer();
        var other = new Issuer();
        using var h = new Harness(GateFor(issuer, AppIds.Chert));
        string foreign = other.Issue(AppIds.Chert);

        var (code, body) = await h.SendAsync("POST", "/v1/services",
            """{"name":"rlrs.chert","port":8930}""", foreign);
        Assert.Equal(HttpStatusCode.Unauthorized, code);
        Assert.Contains(ErrorCodes.AuthFailed, body);
    }

    [Fact]
    public async Task 白名单外的app返回403_E_FORBIDDEN()
    {
        var issuer = new Issuer();
        using var h = new Harness(GateFor(issuer, AppIds.Chert));
        string basalt = issuer.Issue(AppIds.Basalt);

        var (code, body) = await h.SendAsync("POST", "/v1/services",
            """{"name":"rlrs.basalt","port":8925}""", basalt);
        Assert.Equal(HttpStatusCode.Forbidden, code);
        Assert.Contains(ErrorCodes.Forbidden, body);
    }

    [Fact]
    public async Task 未配置白名单时任何已登记app的令牌都可调用()
    {
        var issuer = new Issuer();
        using var h = new Harness(GateFor(issuer));
        string basalt = issuer.Issue(AppIds.Basalt);

        var (code, body) = await h.SendAsync("POST", "/v1/services",
            """{"name":"rlrs.basalt","port":8925}""", basalt);
        Assert.Equal(HttpStatusCode.Created, code);
        Assert.Contains("\"ok\":true", body);
    }

    [Fact]
    public async Task 令牌可跨多个写操作复用且不消耗()
    {
        var issuer = new Issuer();
        using var h = new Harness(GateFor(issuer, AppIds.Chert));
        string token = issuer.Issue(AppIds.Chert);

        var (c1, _) = await h.SendAsync("POST", "/v1/services", """{"name":"rlrs.chert","port":8930}""", token);
        var (c2, _) = await h.SendAsync("POST", "/v1/services",
            """{"name":"xfer.3a7b1e04-1f2c-4d5e-8a9b-0c1d2e3f4a5b","port":9010,"ttl_seconds":600}""", token);
        Assert.Equal(HttpStatusCode.Created, c1);
        Assert.Equal(HttpStatusCode.Created, c2);
    }

    [Fact]
    public void FromDigest解析合法摘要并拒绝非法输入()
    {
        var issuer = new Issuer();
        var gate = LithicTokenGate.FromDigest(Ed25519Helper.EncodePublicDigest(issuer.Authority.IssuerPublicKey));
        Assert.Equal(issuer.Authority.PublicDigest, gate.IssuerPublicDigest);
        Assert.Equal(issuer.Authority.Fingerprint, gate.IssuerFingerprint);
        Assert.False(gate.HasAppAllowlist);

        Assert.Throws<ArgumentException>(() => LithicTokenGate.FromDigest("not-an-ed25519-key"));
        Assert.Throws<ArgumentException>(() =>
            LithicTokenGate.FromPublicKey(issuer.Authority.IssuerPublicKey, new[] { "rlrs.cobalt" }));
    }
}
