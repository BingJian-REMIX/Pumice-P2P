using System.Text.Json;
using Pumice.P2P;

namespace Pumice.Daemon;

/// <summary>
/// Pumice 守护进程本机控制面路由（loopback HTTP / JSON）。
/// <para>
/// 只暴露链路层能力：状态、服务表注册/注销、局域网发现、握手码、建链与关闭。
/// RLRS-Protocol 的 JSON-RPC 信封、action、令牌与文件状态机属于生态应用层，不在此实现；
/// 可选的 <see cref="LithicTokenGate"/> 只对调用方身份令牌做 Ed25519 离线验签。
/// </para>
/// </summary>
public sealed class DaemonControlPlane
{
    private readonly DaemonState _state;
    private readonly Action _shutdown;
    private readonly LithicTokenGate? _lithicGate;

    public DaemonControlPlane(DaemonState state, Action shutdown, LithicTokenGate? lithicGate = null)
    {
        _state = state;
        _shutdown = shutdown;
        _lithicGate = lithicGate;
    }

    public ControlResponse Handle(ControlRequest request)
    {
        string path = request.Path.TrimEnd('/');
        string method = request.Method;

        if (_lithicGate is not null && !_lithicGate.TryAuthorize(request, out _, out var denied))
            return denied!;

        if (method == "GET" && path == "/v1/status")
            return ControlResponse.Ok(_state.Status(_lithicGate?.Describe() ?? LithicTokenGate.OpenDescriptor()));
        if (method == "GET" && path == "/v1/services")
            return ControlResponse.Ok(new { ok = true, services = _state.Services.Snapshot() });
        if (method == "POST" && path == "/v1/services") return RegisterService(request.Body);
        if (method == "POST" && path == "/v1/services/unregister") return UnregisterService(request.Body);
        if (method == "DELETE" && path.StartsWith("/v1/services/", StringComparison.Ordinal))
            return UnregisterService(request.Body, path["/v1/services/".Length..]);

        if (method == "GET" && path == "/v1/peers")
        {
            var peers = _state.Peers.Values
                .OrderByDescending(p => p.LastSeenUtc)
                .Select(p => new { fingerprint = p.Fingerprint, device_name = p.DeviceName,
                    app_version = p.AppVersion, label = p.Label, can_connect = p.CanConnect,
                    can_listen = p.CanListen, candidates = p.Candidates.Select(c => c.ToString()).ToArray() })
                .ToArray();
            return ControlResponse.Ok(new { ok = true, peers });
        }

        if (method == "POST" && path == "/v1/offer") return CreateOffer(request.Body);
        if (method == "POST" && path == "/v1/answer") return CreateAnswer(request.Body);
        if (method == "GET" && path == "/v1/links")
            return ControlResponse.Ok(new { ok = true, links = _state.Links.Select(ToLinkDto).ToArray() });
        if (method == "POST" && path == "/v1/links") return LinkAsync(request.Body);
        if (method == "POST" && path.EndsWith("/retry", StringComparison.Ordinal) &&
            path.StartsWith("/v1/links/", StringComparison.Ordinal))
        {
            string id = path["/v1/links/".Length..^"/retry".Length];
            return _state.RetryLink(id)
                ? ControlResponse.Ok(new { ok = true, retried = id })
                : ControlResponse.NotFound("E_NOT_FOUND", $"链路 {id} 不存在");
        }
        if (method == "POST" && path.EndsWith("/proxy", StringComparison.Ordinal) &&
            path.StartsWith("/v1/links/", StringComparison.Ordinal))
        {
            string id = path["/v1/links/".Length..^"/proxy".Length];
            return AddServiceProxy(id, request.Body);
        }
        if (method == "DELETE" && path.StartsWith("/v1/links/", StringComparison.Ordinal))
        {
            string id = path["/v1/links/".Length..];
            return _state.RemoveLink(id)
                ? ControlResponse.Ok(new { ok = true, removed = id })
                : ControlResponse.NotFound("E_NOT_FOUND", $"链路 {id} 不存在");
        }

        if (method == "POST" && path == "/v1/shutdown")
        {
            _ = Task.Run(_shutdown);
            return ControlResponse.Ok(new { ok = true, shutting_down = true });
        }

        return ControlResponse.NotFound("E_ROUTE_NOT_FOUND", $"未知控制面路由：{method} {path}");
    }

    private static JsonDocument? ParseBody(string body, out ControlResponse? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(body))
        {
            error = ControlResponse.BadRequest("E_INVALID_PARAMS", "请求体不能为空");
            return null;
        }
        try
        {
            var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                doc.Dispose();
                error = ControlResponse.BadRequest("E_INVALID_PARAMS", "请求体必须是 JSON 对象");
                return null;
            }
            return doc;
        }
        catch (JsonException ex)
        {
            error = ControlResponse.BadRequest("E_INVALID_PARAMS", "JSON 解析失败：" + ex.Message);
            return null;
        }
    }

    private static string? GetString(JsonElement root, string name)
        => root.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static int? GetInt(JsonElement root, string name)
        => root.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out int n)
            ? n : null;

    private static bool GetBool(JsonElement root, string name, bool fallback = false)
        => root.TryGetProperty(name, out var v) && v.ValueKind is JsonValueKind.True or JsonValueKind.False
            ? v.GetBoolean() : fallback;

    private ControlResponse RegisterService(string body)
    {
        using var doc = ParseBody(body, out var error);
        if (error is not null) return error;
        var root = doc!.RootElement;

        string? name = GetString(root, "name");
        int? port = GetInt(root, "port");
        if (string.IsNullOrWhiteSpace(name) || port is null)
            return ControlResponse.BadRequest("E_INVALID_PARAMS", "缺少 name 或 port");

        int? ttl = GetInt(root, "ttl_seconds");
        TimeSpan? ttlSpan = ttl is { } t ? TimeSpan.FromSeconds(t) : null;
        if (!_state.Services.TryRegister(name!, port.Value, out string regError, GetString(root, "owner"), ttlSpan))
            return RegistryError(regError);

        return ControlResponse.Created(new { ok = true, service = _state.Services.Get(name!) });
    }

    private ControlResponse UnregisterService(string body, string? pathName = null)
    {
        string? name = pathName;
        string? owner = null;
        if (!string.IsNullOrWhiteSpace(body))
        {
            using var doc = ParseBody(body, out var error);
            if (error is not null) return error;
            name ??= GetString(doc!.RootElement, "name");
            owner = GetString(doc!.RootElement, "owner");
        }
        if (string.IsNullOrWhiteSpace(name))
            return ControlResponse.BadRequest("E_INVALID_PARAMS", "缺少 name");

        if (!_state.Services.TryUnregister(name!, out string unregError, owner))
            return RegistryError(unregError);

        return ControlResponse.Ok(new { ok = true, removed = name });
    }

    private static ControlResponse RegistryError(string error)
    {
        int sep = error.IndexOf(": ", StringComparison.Ordinal);
        string code = sep < 0 ? error : error[..sep];
        string message = sep < 0 ? error : error[(sep + 2)..];
        return code switch
        {
            "E_FORBIDDEN" => ControlResponse.Forbidden(code, message),
            "E_NOT_FOUND" => ControlResponse.NotFound(code, message),
            _ => ControlResponse.BadRequest(code, message),
        };
    }

    private ControlResponse CreateOffer(string body)
    {
        using var doc = ParseBody(body, out var error);
        if (error is not null) return error;
        var root = doc!.RootElement;

        try
        {
            var offer = _state.CreateOfferAsync(
                GetString(root, "label"),
                GetInt(root, "target_port"),
                GetBool(root, "try_stun"),
                GetBool(root, "try_upnp")).GetAwaiter().GetResult();

            return ControlResponse.Created(new
            {
                ok = true,
                code = offer.Encode(),
                fingerprint = offer.Fingerprint,
                expires_at = offer.ExpiresAt,
                candidates = offer.Candidates,
            });
        }
        catch (Exception ex)
        {
            return ControlResponse.Unavailable("E_INTERNAL", "生成握手码失败：" + ex.Message);
        }
    }

    private ControlResponse CreateAnswer(string body)
    {
        using var doc = ParseBody(body, out var error);
        if (error is not null) return error;
        var root = doc!.RootElement;
        string? code = GetString(root, "code");
        string decodeError = "";
        P2POffer? offer = null;
        if (string.IsNullOrWhiteSpace(code) || !P2POffer.TryDecode(code, out offer, out decodeError) || offer is null)
            return ControlResponse.BadRequest("E_INVALID_PARAMS", "握手码无效：" + decodeError);

        try
        {
            var answer = _state.CreateAnswerAsync(offer, GetString(root, "label"),
                GetBool(root, "try_stun"), GetBool(root, "try_upnp")).GetAwaiter().GetResult();
            return ControlResponse.Created(new
            {
                ok = true,
                code = answer.Encode(),
                fingerprint = answer.Fingerprint,
                peer_fingerprint = offer.Fingerprint,
                expires_at = answer.ExpiresAt,
            });
        }
        catch (Exception ex)
        {
            return ControlResponse.Unavailable("E_INTERNAL", "生成 answer 失败：" + ex.Message);
        }
    }

    private ControlResponse LinkAsync(string body)
    {
        using var doc = ParseBody(body, out var error);
        if (error is not null) return error;
        var root = doc!.RootElement;
        string? code = GetString(root, "code");
        string? fingerprint = GetString(root, "peer_fingerprint");
        int proxyPort = GetInt(root, "preferred_proxy_port") ?? 0;

        try
        {
            var record = _state.LinkAsync(code, fingerprint, proxyPort).GetAwaiter().GetResult();
            return ControlResponse.Created(new { ok = true, link = ToLinkDto(record) });
        }
        catch (ArgumentException ex)
        {
            return ControlResponse.BadRequest("E_INVALID_PARAMS", ex.Message);
        }
        catch (KeyNotFoundException ex)
        {
            return ControlResponse.NotFound("E_NOT_FOUND", ex.Message);
        }
        catch (PlatformNotSupportedException ex)
        {
            return ControlResponse.Unavailable("E_CAPABILITY_MISSING", ex.Message);
        }
        catch (Exception ex)
        {
            return ControlResponse.Unavailable("E_ROUTE_NOT_FOUND", "建链失败：" + ex.Message);
        }
    }

    private ControlResponse AddServiceProxy(string linkId, string body)
    {
        using var doc = ParseBody(body, out var error);
        if (error is not null) return error;
        string? service = GetString(doc!.RootElement, "service");
        int preferredPort = GetInt(doc!.RootElement, "preferred_proxy_port") ?? 0;
        if (string.IsNullOrWhiteSpace(service))
            return ControlResponse.BadRequest("E_INVALID_PARAMS", "缺少 service");
        try
        {
            int port = _state.AddServiceProxy(linkId, service!, preferredPort);
            return ControlResponse.Created(new { ok = true, service, proxy_port = port });
        }
        catch (KeyNotFoundException ex) { return ControlResponse.NotFound("E_NOT_FOUND", ex.Message); }
        catch (ArgumentException ex) { return ControlResponse.BadRequest("E_INVALID_PARAMS", ex.Message); }
        catch (InvalidOperationException ex) { return ControlResponse.BadRequest("E_FORBIDDEN", ex.Message); }
        catch (Exception ex) { return ControlResponse.Unavailable("E_ROUTE_NOT_FOUND", "挂接具名服务代理失败：" + ex.Message); }
    }

    private static object ToLinkDto(LinkRecord record) => record.ToDto();
}
