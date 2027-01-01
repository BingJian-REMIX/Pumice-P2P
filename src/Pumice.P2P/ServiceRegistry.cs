using Pumice.P2P.Protocol;

namespace Pumice.P2P;

/// <summary>服务表中的一条生态级路由。</summary>
public sealed record PumiceServiceEntry(
    string Name,
    int Port,
    string? Owner = null,
    string? AppId = null,
    DateTimeOffset? ExpiresAt = null,
    bool Dynamic = false)
{
    /// <summary>按次数据面服务是否已过 TTL。</summary>
    public bool IsExpired(DateTimeOffset? now = null)
        => ExpiresAt is { } exp && (now ?? DateTimeOffset.UtcNow) >= exp;
}

/// <summary>
/// RLRS 生态级多服务表：按服务名把字节流路由到本机端口。
/// <para>
/// 只管「服务名 → 本机端口」这一层，不解析任何 RLRS-Protocol 业务语义（SPEC §1.2）。
/// 允许的名字严格限定为：
/// <list type="bullet">
/// <item><description><c>rlrs</c>：Brain 汇流服务；</description></item>
/// <item><description><c>rlrs.&lt;slug&gt;</c>：14 项注册成员的控制面（<see cref="RlrsServiceRoutes.IsAppService"/>）；</description></item>
/// <item><description><c>xfer.&lt;uuid&gt;</c>：文件流转数据面按次服务，带 TTL 自动回收。</description></item>
/// </list>
/// 表外名字拒绝注册；解析不到时返回 <c>null</c>，由 <see cref="P2PTunnel"/> 以中止码
/// <see cref="P2PTunnel.AbortRouteNotFound"/>（<c>0x5003</c>）明确拒绝，绝不静默回退默认端口。
/// </para>
/// </summary>
public sealed class PumiceServiceRegistry
{
    /// <summary>按次数据面服务的默认有效期（与握手码 TTL 一致）。</summary>
    public static readonly TimeSpan DefaultTransferTtl = P2POffer.Ttl;

    private readonly object _gate = new();
    private readonly Dictionary<string, PumiceServiceEntry> _entries = new(StringComparer.Ordinal);

    public PumiceServiceRegistry() => LiveView = new LiveStaticView(this);

    /// <summary>
    /// 实时服务表视图：可直接作为 <c>AutoLinkOptions.Services</c> / <c>StartHostAsync(services:)</c> 传入。
    /// <para>
    /// 每条具名流到达时才查表，因此在线注册/注销、以及断线重连后都会自动挂上当前服务，
    /// 不必像 <see cref="BuildStaticSnapshot"/> 那样把建链那一刻的快照焊死在链路上。
    /// </para>
    /// </summary>
    public IReadOnlyDictionary<string, int> LiveView { get; }

    /// <summary>当前未过期的条目数。</summary>
    public int Count
    {
        get
        {
            lock (_gate)
            {
                PruneExpiredCore(DateTimeOffset.UtcNow);
                return _entries.Count;
            }
        }
    }

    /// <summary>
    /// 注册一条服务路由。同名重注册会覆盖；带 Owner 的条目只能由同一 Owner 更新或注销。
    /// </summary>
    /// <param name="name">服务名。</param>
    /// <param name="port">本机 TCP 目标端口（1..65535）。</param>
    /// <param name="owner">注册方标识（如 app_id 或进程令牌），可为空。</param>
    /// <param name="ttl">有效期；数据面服务缺省 <see cref="DefaultTransferTtl"/>。</param>
    /// <param name="error">失败原因，带 SPEC §4.4 错误码前缀。</param>
    public bool TryRegister(
        string name, int port, out string error, string? owner = null, TimeSpan? ttl = null)
    {
        error = "";
        if (!TryClassify(name, out var appId, out var dynamic, out error)) return false;
        if (port is < 1 or > 65535)
        {
            error = "E_INVALID_PARAMS: 端口必须在 1..65535";
            return false;
        }

        var effectiveTtl = ttl ?? (dynamic ? DefaultTransferTtl : null);
        if (effectiveTtl is { } t && t <= TimeSpan.Zero)
        {
            error = "E_INVALID_PARAMS: ttl 必须为正数";
            return false;
        }

        lock (_gate)
        {
            var now = DateTimeOffset.UtcNow;
            PruneExpiredCore(now);

            if (_entries.TryGetValue(name!, out var existing) &&
                !string.IsNullOrEmpty(existing.Owner) &&
                !string.Equals(existing.Owner, owner, StringComparison.Ordinal))
            {
                error = $"E_FORBIDDEN: 服务 {name} 由 {existing.Owner} 注册";
                return false;
            }

            _entries[name!] = new PumiceServiceEntry(
                name!, port,
                owner,
                appId,
                effectiveTtl is { } ttlValue ? now + ttlValue : null,
                dynamic || effectiveTtl is not null);
            return true;
        }
    }

    /// <summary>注销一条服务路由。</summary>
    public bool TryUnregister(string name, out string error, string? owner = null)
    {
        error = "";
        if (string.IsNullOrWhiteSpace(name))
        {
            error = "E_INVALID_PARAMS: 服务名不能为空";
            return false;
        }

        lock (_gate)
        {
            if (!_entries.TryGetValue(name, out var existing) || existing.IsExpired())
            {
                error = $"E_NOT_FOUND: 服务 {name} 未登记";
                return false;
            }
            if (!string.IsNullOrEmpty(existing.Owner) &&
                !string.Equals(existing.Owner, owner, StringComparison.Ordinal))
            {
                error = $"E_FORBIDDEN: 服务 {name} 由 {existing.Owner} 注册";
                return false;
            }
            _entries.Remove(name);
            return true;
        }
    }

    /// <summary>按服务名解析本机端口；未登记或已过期返回 <c>null</c>（对端会收到 <c>0x5003</c>）。</summary>
    public int? Resolve(string name)
    {
        if (string.IsNullOrWhiteSpace(name)) return null;
        lock (_gate)
        {
            if (!_entries.TryGetValue(name, out var entry)) return null;
            if (entry.IsExpired())
            {
                _entries.Remove(name);
                return null;
            }
            return entry.Port;
        }
    }

    /// <summary>可直接作为 <c>AutoLinkOptions.ResolveService</c> / <c>StartHostAsync(resolveService:)</c> 传入。</summary>
    public Func<string, int?> ResolveService => Resolve;

    /// <summary>取单条路由详情。</summary>
    public PumiceServiceEntry? Get(string name)
    {
        if (string.IsNullOrWhiteSpace(name)) return null;
        lock (_gate)
        {
            if (!_entries.TryGetValue(name, out var entry)) return null;
            if (entry.IsExpired())
            {
                _entries.Remove(name);
                return null;
            }
            return entry;
        }
    }

    /// <summary>当前未过期路由的快照（按名称排序）。</summary>
    public IReadOnlyList<PumiceServiceEntry> Snapshot()
    {
        lock (_gate)
        {
            PruneExpiredCore(DateTimeOffset.UtcNow);
            return _entries.Values.OrderBy(e => e.Name, StringComparer.Ordinal).ToArray();
        }
    }

    /// <summary>静态服务表快照，供 <c>AutoLinkOptions.Services</c> / <c>StartHostAsync(services:)</c> 使用。</summary>
    public IReadOnlyDictionary<string, int> BuildStaticSnapshot()
    {
        lock (_gate)
        {
            PruneExpiredCore(DateTimeOffset.UtcNow);
            return _entries.Values.Where(e => !e.Dynamic)
                .ToDictionary(e => e.Name, e => e.Port, StringComparer.Ordinal);
        }
    }

    /// <summary>清理所有已过期的按次数据面服务，返回清理条数。</summary>
    public int PruneExpired() => PruneExpiredCore(DateTimeOffset.UtcNow);

    /// <summary>清空服务表（仅守护进程关闭或测试使用）。</summary>
    public void Clear()
    {
        lock (_gate) _entries.Clear();
    }

    private int PruneExpiredCore(DateTimeOffset now)
    {
        var expired = _entries.Where(kv => kv.Value.IsExpired(now)).Select(kv => kv.Key).ToArray();
        foreach (var key in expired) _entries.Remove(key);
        return expired.Length;
    }

    private static bool TryClassify(string? name, out string? appId, out bool dynamic, out string error)
    {
        appId = null;
        dynamic = false;
        error = "";

        if (string.IsNullOrWhiteSpace(name))
        {
            error = "E_INVALID_PARAMS: 服务名不能为空";
            return false;
        }
        if (!RlrsServiceRoutes.IsValidServiceName(name))
        {
            error = "E_ROUTE_NOT_FOUND: 服务名超过 255 字节上限";
            return false;
        }
        if (string.Equals(name, RlrsServiceRoutes.ConvergenceService, StringComparison.Ordinal))
        {
            appId = "rlrs.brain";
            return true;
        }
        if (RlrsServiceRoutes.IsAppService(name))
        {
            appId = name;
            return true;
        }
        if (RlrsServiceRoutes.TryParseTransferService(name, out _))
        {
            dynamic = true;
            return true;
        }

        error = $"E_ROUTE_NOT_FOUND: 服务名 {name} 不在 RLRS 生态注册表内";
        return false;
    }

    /// <summary><see cref="LiveView"/> 的实现：把查找实时转给 <see cref="Resolve"/>。</summary>
    private sealed class LiveStaticView(PumiceServiceRegistry registry) : IReadOnlyDictionary<string, int>
    {
        public int this[string key] => registry.Resolve(key)
            ?? throw new KeyNotFoundException($"服务 {key} 未登记");

        public IEnumerable<string> Keys => registry.Snapshot().Select(e => e.Name);
        public IEnumerable<int> Values => registry.Snapshot().Select(e => e.Port);
        public int Count => registry.Count;

        public bool ContainsKey(string key) => registry.Resolve(key) is not null;

        public bool TryGetValue(string key, out int value)
        {
            var port = registry.Resolve(key);
            if (port is null) { value = 0; return false; }
            value = port.Value;
            return true;
        }

        public IEnumerator<KeyValuePair<string, int>> GetEnumerator()
            => registry.Snapshot().Select(e => new KeyValuePair<string, int>(e.Name, e.Port)).GetEnumerator();

        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
    }
}
