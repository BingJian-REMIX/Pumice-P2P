using System.Net;
using System.Text;
using System.Text.Json;
using Lithic.Client;
using Lithic.Client.Auth;
using Pumice.P2P;
using Rlrs.Protocol;

namespace Pumice.Daemon;

/// <summary>
/// Pumice 守护进程 CLI：
///   pumice-daemon daemon [--port 47626] [--udp-port 47810] [--target-port 25565] [--no-discovery] [--no-auto-reconnect]
///   pumice-daemon status | services | register | unregister | peers | offer | answer | link | retry | proxy | shutdown | selftest
/// 控制面只监听 127.0.0.1，且不解析 RLRS-Protocol 业务语义。
/// </summary>
public static class Program
{
    public const int DefaultControlPort = 47626;

    public static async Task<int> Main(string[] args)
    {
        try { Console.OutputEncoding = new UTF8Encoding(false); } catch { }

        if (args.Length == 0) return PrintHelp();
        string command = args[0].ToLowerInvariant();
        var opts = Options.Parse(args.Skip(1));

        switch (command)
        {
            case "daemon": return RunDaemon(opts);
            case "status": return await CallAsync(opts, "GET", "/v1/status").ConfigureAwait(false);
            case "services": return await CallAsync(opts, "GET", "/v1/services").ConfigureAwait(false);
            case "register": return await RegisterAsync(opts).ConfigureAwait(false);
            case "unregister": return await UnregisterAsync(opts).ConfigureAwait(false);
            case "peers": return await CallAsync(opts, "GET", "/v1/peers").ConfigureAwait(false);
            case "offer": return await OfferAsync(opts).ConfigureAwait(false);
            case "answer": return await AnswerAsync(opts).ConfigureAwait(false);
            case "link": return await LinkAsync(opts).ConfigureAwait(false);
            case "retry": return await RetryAsync(opts).ConfigureAwait(false);
            case "proxy": return await ProxyAsync(opts).ConfigureAwait(false);
            case "shutdown": return await CallAsync(opts, "POST", "/v1/shutdown", "{}").ConfigureAwait(false);
            case "selftest": return SelfTest(opts);
            case "help" or "--help" or "-h": return PrintHelp();
            default:
                Console.Error.WriteLine($"未知命令：{command}");
                return 2;
        }
    }

    private static int PrintHelp()
    {
        Console.WriteLine("pumice-daemon —— Pumice P2P 守护进程与生态级服务表");
        Console.WriteLine();
        Console.WriteLine("  daemon [--port 47626] [--udp-port 47810] [--target-port 25565] [--no-discovery] [--label X]");
        Console.WriteLine("         [--no-auto-reconnect] [--reconnect-base-ms 1000] [--reconnect-max-ms 30000]");
        Console.WriteLine("         [--max-reconnect-attempts 0] [--connect-timeout-ms 5000]");
        Console.WriteLine("         [--lithic-issuer ed25519:<base64url>] [--lithic-allowed-apps rlrs.chert,...]");
        Console.WriteLine("  status | services | peers | shutdown   [--port N]");
        Console.WriteLine("  register <service_name> <local_port> [--owner X] [--ttl-seconds N] [--port N]");
        Console.WriteLine("  unregister <service_name> [--owner X] [--port N]");
        Console.WriteLine("  offer [--try-stun] [--try-upnp] [--label X] [--port N]");
        Console.WriteLine("  answer <code> [--port N]");
        Console.WriteLine("  link (--code <code> | --peer-fingerprint <fp>) [--proxy-port N] [--port N]");
        Console.WriteLine("  retry <link-id> [--port N]");
        Console.WriteLine("  proxy <link-id> <service_name> [--proxy-port N] [--port N]");
        Console.WriteLine("  selftest");
        Console.WriteLine();
        Console.WriteLine("  --token <token> | --token-file <path>   写操作携带 Lithic 令牌（--lithic-issuer 启用门时必填）");
        Console.WriteLine("服务名：rlrs / rlrs.<slug>（14 项注册表）/ xfer.<uuid>（按次数据面）");
        Console.WriteLine("边界：只做字节流路由与链路管理；RLRS-Protocol 语义由生态应用层实现。");
        return 0;
    }

    private static int RunDaemon(Options o)
    {
        LithicTokenGate? lithicGate = null;
        if (!string.IsNullOrWhiteSpace(o.LithicIssuer))
        {
            try
            {
                lithicGate = LithicTokenGate.FromDigest(o.LithicIssuer, o.LithicAllowedApps);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("--lithic-issuer 配置无效：" + ex.Message);
                return 2;
            }
        }

        var reconnect = new ReconnectPolicy(
            Enabled: !o.NoAutoReconnect,
            BaseDelay: o.ReconnectBaseMs is { } b ? TimeSpan.FromMilliseconds(b) : null,
            MaxDelay: o.ReconnectMaxMs is { } m ? TimeSpan.FromMilliseconds(m) : null,
            MaxAttempts: o.MaxReconnectAttempts ?? 0,
            ConnectTimeout: o.ConnectTimeoutMs is { } c ? TimeSpan.FromMilliseconds(c) : null);
        using var state = new DaemonState(o.UdpPort, o.TargetPort, startDiscovery: !o.NoDiscovery,
                                          label: o.Label, reconnect: reconnect);
        using var shutdownSignal = new ManualResetEventSlim(false);
        LoopbackHttpServer server;

        try
        {
            server = new LoopbackHttpServer(IPAddress.Loopback, o.ControlPort,
                new DaemonControlPlane(state, () => shutdownSignal.Set(), lithicGate).Handle);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"控制面监听失败：{ex.Message}（是否已有守护进程在端口 {o.ControlPort}？）");
            return 1;
        }

        using (server)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                ok = true,
                daemon = true,
                version = DaemonState.Version,
                control_port = server.Port,
                udp_port = state.UdpPort,
                identity_fingerprint = state.Identity.Fingerprint,
                discovery = state.Discovery is not null,
                reconnect = new { enabled = reconnect.Enabled,
                                  base_delay_ms = (int)reconnect.EffectiveBaseDelay.TotalMilliseconds,
                                  max_delay_ms = (int)reconnect.EffectiveMaxDelay.TotalMilliseconds,
                                  max_attempts = reconnect.EffectiveMaxAttempts,
                                  connect_timeout_ms = (int)reconnect.EffectiveConnectTimeout.TotalMilliseconds },
                link = new { can_initiate_quic = PlatformSupport.QuicLink.CanInitiateQuic,
                             can_host_quic = PlatformSupport.QuicLink.CanHostQuic },
                auth = lithicGate?.Describe() ?? LithicTokenGate.OpenDescriptor(),
            }));
            Console.Out.Flush();

            Console.CancelKeyPress += (_, e) => { e.Cancel = true; shutdownSignal.Set(); };
            shutdownSignal.Wait();
        }

        Console.WriteLine("Pumice 守护进程已退出。");
        return 0;
    }

    private static async Task<int> CallAsync(Options o, string method, string path, string? body = null)
    {
        string? token = o.Token;
        if (token is null && !string.IsNullOrWhiteSpace(o.TokenFile))
        {
            try { token = File.ReadAllText(o.TokenFile).Trim(); }
            catch (Exception ex)
            {
                Console.WriteLine(JsonSerializer.Serialize(new { ok = false, error = "读取 --token-file 失败：" + ex.Message }));
                return 2;
            }
        }

        try
        {
            using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
            using var req = new HttpRequestMessage(new HttpMethod(method), $"http://127.0.0.1:{o.ControlPort}{path}");
            if (!string.IsNullOrWhiteSpace(token))
                req.Headers.TryAddWithoutValidation("Authorization", "Bearer " + token);
            if (body is not null) req.Content = new StringContent(body, Encoding.UTF8, "application/json");
            using var resp = await client.SendAsync(req).ConfigureAwait(false);
            string text = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
            Console.WriteLine(text);
            return resp.IsSuccessStatusCode ? 0 : 1;
        }
        catch (Exception ex)
        {
            Console.WriteLine(JsonSerializer.Serialize(new { ok = false, error = ex.Message }));
            return 1;
        }
    }

    private static async Task<int> RegisterAsync(Options o)
    {
        if (o.Positional.Count < 2)
        {
            Console.Error.WriteLine("用法：pumice-daemon register <service_name> <local_port>");
            return 2;
        }
        if (!int.TryParse(o.Positional[1], out int port))
        {
            Console.Error.WriteLine("local_port 必须是整数");
            return 2;
        }
        var payload = new Dictionary<string, object> { ["name"] = o.Positional[0], ["port"] = port };
        if (o.Owner is not null) payload["owner"] = o.Owner;
        if (o.TtlSeconds is { } ttl) payload["ttl_seconds"] = ttl;
        return await CallAsync(o, "POST", "/v1/services", JsonSerializer.Serialize(payload)).ConfigureAwait(false);
    }

    private static async Task<int> UnregisterAsync(Options o)
    {
        if (o.Positional.Count < 1)
        {
            Console.Error.WriteLine("用法：pumice-daemon unregister <service_name>");
            return 2;
        }
        var payload = new Dictionary<string, object> { ["name"] = o.Positional[0] };
        if (o.Owner is not null) payload["owner"] = o.Owner;
        return await CallAsync(o, "POST", "/v1/services/unregister", JsonSerializer.Serialize(payload)).ConfigureAwait(false);
    }

    private static async Task<int> OfferAsync(Options o)
    {
        var payload = new Dictionary<string, object>();
        if (o.Label is not null) payload["label"] = o.Label;
        if (o.TryStun) payload["try_stun"] = true;
        if (o.TryUpnp) payload["try_upnp"] = true;
        return await CallAsync(o, "POST", "/v1/offer", JsonSerializer.Serialize(payload)).ConfigureAwait(false);
    }

    private static async Task<int> AnswerAsync(Options o)
    {
        if (o.Positional.Count < 1)
        {
            Console.Error.WriteLine("用法：pumice-daemon answer <code>");
            return 2;
        }
        return await CallAsync(o, "POST", "/v1/answer",
            JsonSerializer.Serialize(new { code = o.Positional[0] })).ConfigureAwait(false);
    }

    private static async Task<int> LinkAsync(Options o)
    {
        if (o.Code is null && o.PeerFingerprint is null)
        {
            Console.Error.WriteLine("用法：pumice-daemon link (--code <code> | --peer-fingerprint <fp>)");
            return 2;
        }
        var payload = new Dictionary<string, object>();
        if (o.Code is not null) payload["code"] = o.Code;
        if (o.PeerFingerprint is not null) payload["peer_fingerprint"] = o.PeerFingerprint;
        if (o.ProxyPort is { } p) payload["preferred_proxy_port"] = p;
        return await CallAsync(o, "POST", "/v1/links", JsonSerializer.Serialize(payload)).ConfigureAwait(false);
    }

    private static async Task<int> RetryAsync(Options o)
    {
        if (o.Positional.Count < 1 || string.IsNullOrWhiteSpace(o.Positional[0]))
        {
            Console.Error.WriteLine("用法：pumice-daemon retry <link-id>");
            return 2;
        }
        return await CallAsync(o, "POST", $"/v1/links/{Uri.EscapeDataString(o.Positional[0])}/retry", "{}")
            .ConfigureAwait(false);
    }

    private static async Task<int> ProxyAsync(Options o)
    {
        if (o.Positional.Count < 2 || string.IsNullOrWhiteSpace(o.Positional[0]) || string.IsNullOrWhiteSpace(o.Positional[1]))
        {
            Console.Error.WriteLine("用法：pumice-daemon proxy <link-id> <service_name> [--proxy-port N]");
            return 2;
        }
        string payload = JsonSerializer.Serialize(new { service = o.Positional[1], preferred_proxy_port = o.ProxyPort ?? 0 });
        return await CallAsync(o, "POST", $"/v1/links/{Uri.EscapeDataString(o.Positional[0])}/proxy", payload)
            .ConfigureAwait(false);
    }

    private static int SelfTest(Options o)
    {
        int pass = 0, fail = 0;
        void Check(string name, bool cond, string detail = "")
        {
            if (cond) { pass++; Console.WriteLine($"[PASS] {name}"); }
            else { fail++; Console.WriteLine($"[FAIL] {name} {detail}"); }
        }

        using var state = new DaemonState(0, 25565, startDiscovery: false);
        using var shutdown = new ManualResetEventSlim(false);
        using var server = new LoopbackHttpServer(IPAddress.Loopback, 0,
            new DaemonControlPlane(state, () => shutdown.Set()).Handle);

        Check("控制面仅绑定 loopback", IPAddress.IsLoopback(server.BindAddress));
        string root = $"http://127.0.0.1:{server.Port}";
        using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };

        string Get(string path) => client.GetStringAsync(root + path).GetAwaiter().GetResult();
        string Post(string path, string body) =>
            client.PostAsync(root + path, new StringContent(body, Encoding.UTF8, "application/json"))
                  .GetAwaiter().GetResult().Content.ReadAsStringAsync().GetAwaiter().GetResult();

        using (var doc = JsonDocument.Parse(Get("/v1/status")))
        {
            var r = doc.RootElement;
            Check("status 声明版本与协议版本", r.GetProperty("version").GetString() == DaemonState.Version &&
                  r.GetProperty("protocol_version").GetString() == "1.0");
            Check("status 暴露 link 能力位", r.GetProperty("link").TryGetProperty("can_initiate_quic", out _));
            Check("status 暴露自动重连策略", r.GetProperty("reconnect").GetProperty("enabled").GetBoolean());
        }

        string reg = Post("/v1/services", """{"name":"rlrs.basalt","port":8925,"owner":"basalt.exe"}""");
        Check("注册 14 项成员控制面服务", reg.Contains("\"ok\":true") && reg.Contains("8925"), reg);
        Check("Resolve 回调命中", state.Services.Resolve("rlrs.basalt") == 8925);

        string bad = Post("/v1/services", """{"name":"rlrs.cobalt","port":1234}""");
        Check("拒绝表外成员服务", bad.Contains("E_ROUTE_NOT_FOUND"), bad);

        string xfer = Post("/v1/services", """{"name":"xfer.3a7b1e04-1f2c-4d5e-8a9b-0c1d2e3f4a5b","port":9010,"ttl_seconds":1}""");
        Check("注册按次数据面服务", xfer.Contains("\"ok\":true") && xfer.Contains("9010"), xfer);

        string unreg = Post("/v1/services/unregister", """{"name":"rlrs.basalt","owner":"other"}""");
        Check("Owner 不匹配拒绝注销", unreg.Contains("E_FORBIDDEN"), unreg);

        string offer = Post("/v1/offer", "{}");
        Check("生成 CHERT2 握手码", offer.Contains("CHERT2:") && offer.Contains("\"ok\":true"), offer);

        string badRoute = client.GetAsync(root + "/v1/nonexistent").GetAwaiter().GetResult()
            .Content.ReadAsStringAsync().GetAwaiter().GetResult();
        Check("未知路由返回 E_ROUTE_NOT_FOUND", badRoute.Contains("E_ROUTE_NOT_FOUND"), badRoute);

        // ===== 可选 Lithic 令牌门：Lithic.Client 的 LithicTokenAuthority.ForVerifier 离线验签 =====
        var (issuerSeed, issuerPub) = Ed25519Helper.GenerateKeyPair();
        var issuer = new LithicTokenAuthority(issuerSeed);
        var gate = LithicTokenGate.FromPublicKey(issuerPub, new[] { AppIds.Chert });
        using var gatedState = new DaemonState(0, 25565, startDiscovery: false);
        using var gatedServer = new LoopbackHttpServer(IPAddress.Loopback, 0,
            new DaemonControlPlane(gatedState, () => { }, gate).Handle);
        string gatedRoot = $"http://127.0.0.1:{gatedServer.Port}";
        using var gatedClient = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };

        (int Code, string Body) GatedPost(string path, string body, string? bearer)
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, gatedRoot + path)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json"),
            };
            if (bearer is not null) req.Headers.TryAddWithoutValidation("Authorization", "Bearer " + bearer);
            using var resp = gatedClient.Send(req);
            return ((int)resp.StatusCode, resp.Content.ReadAsStringAsync().GetAwaiter().GetResult());
        }

        string gStatus = gatedClient.GetStringAsync(gatedRoot + "/v1/status").GetAwaiter().GetResult();
        Check("Lithic 门：status 暴露 auth.mode=lithic 与签发者摘要",
            gStatus.Contains("\"mode\":\"lithic\"") && gStatus.Contains(issuer.PublicDigest), gStatus);

        var noToken = GatedPost("/v1/services", """{"name":"rlrs.chert","port":8930}""", null);
        Check("Lithic 门：无令牌写操作被拒（401 E_AUTH_REQUIRED）",
            noToken.Code == 401 && noToken.Body.Contains("E_AUTH_REQUIRED"), noToken.Body);

        string ValidToken(string appId) => issuer.IssueToken(new AuthToken(
            appId, Guid.NewGuid().ToString(), Array.Empty<string>(), AccessLevel.L1,
            DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds(), "selftest"));

        var withToken = GatedPost("/v1/services", """{"name":"rlrs.chert","port":8930}""", ValidToken(AppIds.Chert));
        Check("Lithic 门：有效 Ed25519 令牌放行写操作",
            withToken.Code == 201 && withToken.Body.Contains("\"ok\":true"), withToken.Body);

        var offList = GatedPost("/v1/services", """{"name":"rlrs.basalt","port":8925}""", ValidToken(AppIds.Basalt));
        Check("Lithic 门：白名单外 app 返回 403 E_FORBIDDEN",
            offList.Code == 403 && offList.Body.Contains("E_FORBIDDEN"), offList.Body);

        string expiredToken = issuer.IssueToken(new AuthToken(
            AppIds.Chert, Guid.NewGuid().ToString(), Array.Empty<string>(), AccessLevel.L1,
            DateTimeOffset.UtcNow.AddMinutes(-5).ToUnixTimeSeconds(), "selftest"));
        var expired = GatedPost("/v1/services", """{"name":"rlrs.chert","port":8931}""", expiredToken);
        Check("Lithic 门：过期令牌被拒（401 E_AUTH_FAILED）",
            expired.Code == 401 && expired.Body.Contains("E_AUTH_FAILED"), expired.Body);

        var tampered = GatedPost("/v1/services", """{"name":"rlrs.chert","port":8932}""", "AAAA." + ValidToken(AppIds.Chert));
        Check("Lithic 门：篡改令牌被拒（401 E_AUTH_FAILED）",
            tampered.Code == 401 && tampered.Body.Contains("E_AUTH_FAILED"), tampered.Body);

        Console.WriteLine($"Pumice 守护进程自检：{pass} PASS / {fail} FAIL");
        return fail == 0 ? 0 : 1;
    }

    private sealed class Options
    {
        public int ControlPort { get; init; } = DefaultControlPort;
        public int UdpPort { get; init; } = P2POffer.DefaultUdpPort;
        public int TargetPort { get; init; } = 25565;
        public bool NoDiscovery { get; init; }
        public bool NoAutoReconnect { get; init; }
        public int? ReconnectBaseMs { get; init; }
        public int? ReconnectMaxMs { get; init; }
        public int? MaxReconnectAttempts { get; init; }
        public int? ConnectTimeoutMs { get; init; }
        public string? Label { get; init; }
        public string? Owner { get; init; }
        public int? TtlSeconds { get; init; }
        public bool TryStun { get; init; }
        public bool TryUpnp { get; init; }
        public string? Code { get; init; }
        public string? PeerFingerprint { get; init; }
        public int? ProxyPort { get; init; }
        public string? LithicIssuer { get; init; }
        public List<string>? LithicAllowedApps { get; init; }
        public string? Token { get; init; }
        public string? TokenFile { get; init; }
        public List<string> Positional { get; init; } = [];

        public static Options Parse(IEnumerable<string> args)
        {
            var list = args.ToList();
            var o = new Options();
            var positional = new List<string>();
            int? controlPort = null, udpPort = null, targetPort = null, ttl = null;
            bool noDiscovery = false, noAutoReconnect = false, tryStun = false, tryUpnp = false;
            string? label = null, owner = null, code = null, fp = null;
            string? lithicIssuer = null, token = null, tokenFile = null;
            List<string>? lithicAllowedApps = null;
            int? proxyPort = null, reconnectBaseMs = null, reconnectMaxMs = null, maxReconnectAttempts = null,
                 connectTimeoutMs = null;

            for (int i = 0; i < list.Count; i++)
            {
                string a = list[i];
                string Next() => i + 1 < list.Count ? list[++i] : throw new ArgumentException($"缺少 {a} 的参数");
                switch (a)
                {
                    case "--port": controlPort = int.Parse(Next()); break;
                    case "--udp-port": udpPort = int.Parse(Next()); break;
                    case "--target-port": targetPort = int.Parse(Next()); break;
                    case "--label": label = Next(); break;
                    case "--owner": owner = Next(); break;
                    case "--ttl-seconds": ttl = int.Parse(Next()); break;
                    case "--code": code = Next(); break;
                    case "--peer-fingerprint": fp = Next(); break;
                    case "--proxy-port": proxyPort = int.Parse(Next()); break;
                    case "--no-discovery": noDiscovery = true; break;
                    case "--no-auto-reconnect": noAutoReconnect = true; break;
                    case "--reconnect-base-ms": reconnectBaseMs = int.Parse(Next()); break;
                    case "--reconnect-max-ms": reconnectMaxMs = int.Parse(Next()); break;
                    case "--max-reconnect-attempts": maxReconnectAttempts = int.Parse(Next()); break;
                    case "--connect-timeout-ms": connectTimeoutMs = int.Parse(Next()); break;
                    case "--try-stun": tryStun = true; break;
                    case "--try-upnp": tryUpnp = true; break;
                    case "--lithic-issuer": lithicIssuer = Next(); break;
                    case "--lithic-allowed-apps":
                        lithicAllowedApps = Next().Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
                        break;
                    case "--token": token = Next(); break;
                    case "--token-file": tokenFile = Next(); break;
                    default: positional.Add(a); break;
                }
            }

            return new Options
            {
                ControlPort = controlPort ?? DefaultControlPort,
                UdpPort = udpPort ?? P2POffer.DefaultUdpPort,
                TargetPort = targetPort ?? 25565,
                NoDiscovery = noDiscovery,
                NoAutoReconnect = noAutoReconnect,
                ReconnectBaseMs = reconnectBaseMs,
                ReconnectMaxMs = reconnectMaxMs,
                MaxReconnectAttempts = maxReconnectAttempts,
                ConnectTimeoutMs = connectTimeoutMs,
                Label = label,
                Owner = owner,
                TtlSeconds = ttl,
                TryStun = tryStun,
                TryUpnp = tryUpnp,
                Code = code,
                PeerFingerprint = fp,
                ProxyPort = proxyPort,
                LithicIssuer = lithicIssuer,
                LithicAllowedApps = lithicAllowedApps,
                Token = token,
                TokenFile = tokenFile,
                Positional = positional,
            };
        }
    }
}
