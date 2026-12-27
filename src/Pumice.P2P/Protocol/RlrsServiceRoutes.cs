namespace Pumice.P2P.Protocol;

/// <summary>
/// RLRS-Protocol v1.0 在 Pumice 这一层的服务名约定（SPEC §3.2 / §3.3 / §3.6）。
/// <para>
/// Pumice 只按服务名把字节流转到正确的本地端口，不解析控制面语义；这里只集中放
/// 服务名的拼法、校验与命名约定，避免生态成员各自硬编码字符串拼错。
/// </para>
/// <list type="bullet">
/// <item><description><c>rlrs</c>：Brain 汇流服务（固定名，SPEC §2）。</description></item>
/// <item><description><c>rlrs.&lt;slug&gt;</c>：各成员控制面服务名，与 <c>app_id</c> 同值（SPEC §2 / §3.2）。</description></item>
/// <item><description><c>xfer.&lt;transfer_id&gt;</c>：文件流转数据面按次创建的服务名（SPEC §3.3）。</description></item>
/// </list>
/// </summary>
public static class RlrsServiceRoutes
{
    /// <summary>协议主版本（SPEC §4）。仅用于注释与日志，Pumice 不据此分叉行为。</summary>
    public const string ProtocolVersion = "1.0";

    /// <summary>Brain 汇流服务的固定名（SPEC §2 <c>service_name</c> 一行）。</summary>
    public const string ConvergenceService = "rlrs";

    /// <summary>成员控制面服务名前缀：<c>rlrs.</c> + <c>&lt;slug&gt;</c>，等于该成员的 <c>app_id</c>。</summary>
    public const string AppServicePrefix = "rlrs.";

    /// <summary>文件流转数据面服务名前缀：<c>xfer.</c> + <c>transfer_id</c>（SPEC §3.3）。</summary>
    public const string TransferServicePrefix = "xfer.";

    /// <summary>
    /// 注册表里固定的 14 个 <c>app_id</c>（SPEC §2 / <c>registry/capabilities.json</c>）。
    /// <c>Cobalt</c> 与 <c>CodeDaily / 多Code</c> 不在此列，也不得分配 <c>app_id</c>。
    /// </summary>
    public static readonly IReadOnlyList<string> RegisteredApps =
    [
        "rlrs.brain", "rlrs.pumice", "rlrs.stratic", "rlrs.chert",
        "rlrs.basalt", "rlrs.breccia", "rlrs.lapidyn", "rlrs.geode",
        "rlrs.magnetite", "rlrs.rhyolite", "rlrs.bedrock", "rlrs.agate",
        "rlrs.lithic", "rlrs.cobble"
    ];

    /// <summary>
    /// 把 <c>app_id</c> 或裸 <c>slug</c> 归一成控制面服务名（<c>rlrs.&lt;slug&gt;</c>）。
    /// </summary>
    /// <param name="appIdOrSlug">如 <c>rlrs.chert</c>（app_id）或 <c>chert</c>（slug）。</param>
    /// <exception cref="ArgumentException">不是合法的 <c>rlrs.&lt;slug&gt;</c> 形式。</exception>
    public static string ForApp(string appIdOrSlug)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(appIdOrSlug);

        var name = appIdOrSlug.StartsWith(AppServicePrefix, StringComparison.Ordinal)
            ? appIdOrSlug
            : AppServicePrefix + appIdOrSlug;

        if (!IsAppService(name))
            throw new ArgumentException($"不是合法的 RLRS 控制面服务名：{appIdOrSlug}（应形如 rlrs.chert）", nameof(appIdOrSlug));

        return name;
    }

    /// <summary>把一次文件流转的 <c>transfer_id</c> 转成数据面服务名 <c>xfer.&lt;transfer_id&gt;</c>。</summary>
    public static string ForTransfer(Guid transferId)
        => TransferServicePrefix + transferId.ToString("D");

    /// <summary>
    /// 同 <see cref="ForTransfer(Guid)"/>，但接受任意合法的 UUID 字符串并归一成小写 D 格式，
    /// 避免同一 <c>transfer_id</c> 因大小写 / 花括号两种写法拼出两条不同的服务名。
    /// </summary>
    /// <exception cref="ArgumentException">不是合法的 UUID。</exception>
    public static string ForTransfer(string transferId)
    {
        if (!Guid.TryParse(transferId, out var parsed))
            throw new ArgumentException($"不是合法的 transfer_id：{transferId}", nameof(transferId));

        return ForTransfer(parsed);
    }

    /// <summary>
    /// 服务名是否在 SPEC §3.2 的界限内：非空，UTF-8 字节数 ≤ <see cref="P2PTunnel.MaxServiceNameBytes"/>（255）。
    /// 长度以**字节**而非字符计 —— 1 字节长度前缀卡的是字节数，含中文的服务名更早触顶。
    /// </summary>
    public static bool IsValidServiceName(string? name)
    {
        if (string.IsNullOrEmpty(name)) return false;
        return System.Text.Encoding.UTF8.GetByteCount(name) <= P2PTunnel.MaxServiceNameBytes;
    }

    /// <summary>
    /// 是否为合法且已注册的成员控制面服务名（<c>rlrs.&lt;slug&gt;</c>，且 slug 在 14 项注册表内）。
    /// 拼写错误或表外名字（如 <c>rlrs.cobalt</c>）一律返回 false，避免把流路由到不存在的成员。
    /// </summary>
    public static bool IsAppService(string? name)
    {
        if (!IsValidServiceName(name)) return false;
        return RegisteredApps.Contains(name!, StringComparer.Ordinal);
    }

    /// <summary>是否为文件流转数据面服务名（<c>xfer.&lt;uuid&gt;</c>），并解出对应的 <c>transfer_id</c>。</summary>
    public static bool TryParseTransferService(string? name, out Guid transferId)
    {
        transferId = Guid.Empty;
        if (!IsValidServiceName(name)) return false;

        var s = name!;
        if (!s.StartsWith(TransferServicePrefix, StringComparison.Ordinal)) return false;

        var id = s.AsSpan(TransferServicePrefix.Length);
        if (id.Length != 36) return false;      // D 格式固定 36 字符
        return Guid.TryParseExact(id, "D", out transferId);
    }
}
