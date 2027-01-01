using Lithic.Client;
using Lithic.Client.Auth;
using Rlrs.Protocol;

namespace Pumice.Daemon;

/// <summary>
/// 可选的控制面 Lithic 令牌门（RLRS-Protocol §6.2 / §6.3）。
/// <para>
/// 守护进程默认只监听 loopback，控制面开放；本类让它在启动时通过 <c>--lithic-issuer</c>
/// 指定 Lithic 令牌签发公钥后，用 <see cref="LithicTokenAuthority.ForVerifier"/> 对写操作
/// （服务注册/注销、生成握手码、建链、挂代理、关机）携带的 <c>Authorization: Bearer &lt;token&gt;</c>
/// 做离线 Ed25519 验签：签名、有效期、<c>app_id</c> 登记、可选调用方白名单。
/// </para>
/// <para>
/// 只验令牌本身，不解析 RLRS-Protocol 的业务信封/action/权限语义 —— 那属于生态应用层；
/// Pumice 仍是只搬字节流的链路层。读操作（GET/HEAD）保持开放，方便生态成员从
/// <c>/v1/status</c> 的 <c>auth</c> 字段发现守护进程是否要求令牌以及签发者公钥。
/// </para>
/// </summary>
public sealed class LithicTokenGate
{
    /// <summary>未启用令牌门时的 auth 模式标识。</summary>
    public const string OpenMode = "loopback-open";

    /// <summary>启用 Lithic 令牌门时的 auth 模式标识。</summary>
    public const string LithicMode = "lithic";

    private const string BearerPrefix = "Bearer ";

    private readonly LithicTokenAuthority _authority;
    private readonly HashSet<string> _allowedApps;

    private LithicTokenGate(LithicTokenAuthority authority, IEnumerable<string>? allowedApps)
    {
        _authority = authority;
        _allowedApps = BuildAllowedApps(allowedApps);
    }

    /// <summary>用 Lithic 令牌签发者的 Ed25519 公钥（32 字节）构造只验证机构。</summary>
    public static LithicTokenGate FromPublicKey(byte[] issuerPublicKey, IEnumerable<string>? allowedApps = null)
    {
        ArgumentNullException.ThrowIfNull(issuerPublicKey);
        return new LithicTokenGate(LithicTokenAuthority.ForVerifier(issuerPublicKey), allowedApps);
    }

    /// <summary>
    /// 用 Lithic 的公开摘要字符串构造：<c>ed25519:&lt;base64url(32 字节公钥)&gt;</c>
    /// （即 Lithic 界面上展示的 PublicDigest，也接受裸 base64url 公钥）。
    /// </summary>
    public static LithicTokenGate FromDigest(string issuerPublicDigest, IEnumerable<string>? allowedApps = null)
    {
        if (!Ed25519Helper.TryDecodePublicDigest(issuerPublicDigest, out var publicKey))
            throw new ArgumentException(
                "issuer 公钥摘要无效：需为 ed25519:<base64url(32 字节公钥)> 或 32 字节 base64url 公钥",
                nameof(issuerPublicDigest));
        return FromPublicKey(publicKey, allowedApps);
    }

    /// <summary>签发者公钥摘要（ed25519:...），与 Lithic 展示一致。</summary>
    public string IssuerPublicDigest => _authority.PublicDigest;

    /// <summary>签发者公钥的 SHA-256 指纹（SHA256:...），供人工核对。</summary>
    public string IssuerFingerprint => _authority.Fingerprint;

    /// <summary>允许调用控制面的 app_id 白名单；空集合表示任何已登记的生态 app 均可。</summary>
    public IReadOnlyCollection<string> AllowedApps => _allowedApps;

    public bool HasAppAllowlist => _allowedApps.Count > 0;

    /// <summary>
    /// 判定一次控制面请求能否放行。<paramref name="token"/> 为验签通过（且白名单允许）的令牌；
    /// 失败时 <paramref name="error"/> 为可直接返回的 401/403 响应。
    /// </summary>
    public bool TryAuthorize(ControlRequest request, out AuthToken? token, out ControlResponse? error)
    {
        token = null;
        error = null;

        // 读操作保持开放：状态/服务表/链路列表本就可读。
        if (string.Equals(request.Method, "GET", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(request.Method, "HEAD", StringComparison.OrdinalIgnoreCase))
            return true;

        string? header = request.Header("Authorization");
        if (string.IsNullOrWhiteSpace(header))
        {
            error = ControlResponse.Unauthorized(ErrorCodes.AuthRequired,
                "控制面已启用 Lithic 令牌校验：缺少 Authorization: Bearer <token>");
            return false;
        }

        string raw = header.Trim();
        if (!raw.StartsWith(BearerPrefix, StringComparison.OrdinalIgnoreCase))
        {
            error = ControlResponse.Unauthorized(ErrorCodes.AuthRequired,
                "Authorization 头格式必须为 Bearer <token>");
            return false;
        }

        raw = raw[BearerPrefix.Length..].Trim();
        if (raw.Length == 0)
        {
            error = ControlResponse.Unauthorized(ErrorCodes.AuthRequired,
                "Authorization 头缺少 token");
            return false;
        }

        AuthToken? parsed;
        try { parsed = _authority.ValidateToken(raw); }
        catch { parsed = null; }
        if (parsed is null)
        {
            error = ControlResponse.Unauthorized(ErrorCodes.AuthFailed,
                "Lithic 令牌无效、已过期或签发者不匹配（Ed25519 验签失败）");
            return false;
        }

        if (_allowedApps.Count > 0 && !_allowedApps.Contains(parsed.AppId))
        {
            error = ControlResponse.Forbidden(ErrorCodes.Forbidden,
                $"调用方 {parsed.AppId} 不在 --lithic-allowed-apps 白名单中");
            return false;
        }

        token = parsed;
        return true;
    }

    /// <summary>写进 <c>/v1/status</c> 的 auth 描述。</summary>
    public object Describe() => new
    {
        mode = LithicMode,
        require_token = true,
        algorithm = "Ed25519",
        issuer_public_digest = _authority.PublicDigest,
        issuer_fingerprint = _authority.Fingerprint,
        allowed_apps = _allowedApps.Count == 0
            ? null
            : _allowedApps.OrderBy(x => x, StringComparer.Ordinal).ToArray(),
        verifier = "Lithic.Client.LithicTokenAuthority.ForVerifier",
    };

    /// <summary>未启用令牌门时的 auth 描述。</summary>
    public static object OpenDescriptor() => new
    {
        mode = OpenMode,
        require_token = false,
    };

    private static HashSet<string> BuildAllowedApps(IEnumerable<string>? allowedApps)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        if (allowedApps is null) return set;
        foreach (string app in allowedApps)
        {
            if (string.IsNullOrWhiteSpace(app)) continue;
            string trimmed = app.Trim();
            if (!AppIds.IsValid(trimmed))
                throw new ArgumentException($"未知生态 app_id：{trimmed}", nameof(allowedApps));
            set.Add(trimmed);
        }
        return set;
    }
}
