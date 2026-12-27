namespace Pumice.P2P;

// 这里必然要碰 QuicListener.IsSupported，而它被标注成仅在 windows/linux/osx 可用 ——
// 但「探测某个平台支不支持」本身就是跨平台代码该做的事，压掉这条分析器告警。
#pragma warning disable CA1416

/// <summary>
/// 本端的 QUIC 方向能力，对应 RLRS-Protocol v1.0 §3.6 发现广播里的 <c>link</c> 字段
/// （<c>can_initiate_quic</c> / <c>can_host_quic</c>）。
/// 调度器据此把发起方向安排在能发起的一端；两端都为 false 时无法建链（本库不提供中继）。
/// </summary>
public readonly record struct QuicLinkCapabilities(bool CanInitiateQuic, bool CanHostQuic);

/// <summary>运行库所在的操作系统族。</summary>
public enum OsFamily
{
    Unknown = 0,
    Windows = 1,
    Linux = 2,
    MacOS = 3,
    Android = 4
}

/// <summary>
/// 平台能力探测：这个库的不同部分对系统的要求不一样，调用方需要能提前知道
/// 「哪些能用、哪些不能用、为什么」。
/// <para>
/// 分工是这样的：STUN 探测、NAT 行为识别、UDP 打洞、握手码编解码只用到 socket 与
/// X25519，三大平台都能跑；QUIC 隧道是唯一有平台门禁的部分 ——
/// Windows 靠随运行时分发的 MsQuic，Linux 需要系统装 libmsquic，
/// macOS 上 .NET 至今没有 MsQuic 后端，隧道无法工作。
/// </para>
/// <para>
/// 探测结果在进程内缓存一次：底层能力不会在运行期变化，而每次调用都去试
/// <c>QuicListener.IsSupported</c> 会拖慢 UI 线程。
/// </para>
/// </summary>
public static class PlatformSupport
{
    private static readonly Lazy<OsFamily> _os = new(DetectOs);
    private static readonly Lazy<bool> _quicListen = new(ProbeQuicListen);
    private static readonly Lazy<bool> _quicConnect = new(ProbeQuicConnect);
    private static readonly Lazy<string> _quicReason = new(BuildQuicReason);
    private static readonly Lazy<string> _quicConnectReason = new(BuildQuicConnectReason);

    /// <summary>
    /// Android 上能监听但连不出去的确切原因。
    /// 真机实测（Android 15 / arm64 / .NET 10.0.16）：libmsquic.so 能加载、QuicListener 能监听、
    /// 外部客户端能连入并完成收发；但 QuicConnection 握手时校验对端证书，
    /// 会走 System.Net.Security.CertificateValidation → Interop.Crypto → 找不到
    /// libSystem.Security.Cryptography.Native.OpenSsl 而抛 TypeInitializationException。
    /// 即 dotnet/runtime#115450，报告时无 workaround。监听方向不校验对端证书，故不受影响。
    /// </summary>
    private const string AndroidConnectGap =
        ".NET for Android 不提供 OpenSSL 原生加密层（libSystem.Security.Cryptography.Native.OpenSsl），" +
        "而 QuicConnection 握手要校验对端证书，必然走到该层，于是抛 TypeInitializationException" +
        "（dotnet/runtime#115450，目前无 workaround）。监听方向不校验对端证书，不受此影响。";

    /// <summary>当前操作系统族。</summary>
    public static OsFamily Os => _os.Value;

    /// <summary>人类可读的系统描述，写日志用（例：<c>Windows 11 (build 22621)</c>）。</summary>
    public static string OsName => Os switch
    {
        // .NET 在 Windows 上一律报 10.0.xxxxx，Win11 只能靠 build 号区分（22000 起）
        OsFamily.Windows => WindowsName(),
        OsFamily.Linux => $"Linux {Environment.OSVersion.Version}",
        OsFamily.MacOS => $"macOS {Environment.OSVersion.Version}",
        // Android 的 OSVersion 报的是内核版本，对用户没什么意义，只留系统名
        OsFamily.Android => "Android",
        _ => $"{Environment.OSVersion.Platform} {Environment.OSVersion.Version}"
    };

    private static string WindowsName()
    {
        var build = Environment.OSVersion.Version.Build;
        var name = build >= 22000 ? "Windows 11" : build >= 10240 ? "Windows 10" : "Windows";
        return build > 0 ? $"{name} (build {build})" : name;
    }

    /// <summary>
    /// 本端的 QUIC 方向能力（RLRS-Protocol §3.6 <c>link</c> 口径）。
    /// 与 <see cref="QuicConnectSupported"/> / <see cref="QuicListenSupported"/> 同源，
    /// 只是打包成协议广播需要的两个字段，避免各成员自己拼错方向。
    /// </summary>
    public static QuicLinkCapabilities QuicLink => new(QuicConnectSupported, QuicListenSupported);

    /// <summary>
    /// 能否以「房主」身份监听 QUIC，等对方连入。Android 上为 true（见 <see cref="AndroidConnectGap"/>）。
    /// </summary>
    public static bool QuicListenSupported => _quicListen.Value;

    /// <summary>
    /// 能否以「加入者」身份对外发起 QUIC 连接。Android 上为 false。
    /// </summary>
    public static bool QuicConnectSupported => _quicConnect.Value;

    /// <summary>
    /// 能否建立双向都完整的 QUIC 隧道。为 false 时仍可能可以监听，
    /// 判 <see cref="P2PTunnel"/> 是否可用请用 <see cref="QuicListenSupported"/> 或
    /// <see cref="P2PTunnel.IsSupported"/>。
    /// </summary>
    public static bool QuicSupported => QuicListenSupported && QuicConnectSupported;

    /// <summary>QUIC 整体不可用的原因与处理办法；可用时返回空串。</summary>
    public static string QuicUnavailableReason => _quicReason.Value;

    /// <summary>无法发起 QUIC 连接的原因；可用时返回空串。可能只是单向受限（Android）。</summary>
    public static string QuicConnectUnavailableReason => _quicConnectReason.Value;

    /// <summary>能否做 X25519 密钥交换（内置纯托管实现，正常平台恒为 true）。</summary>
    public static bool X25519Supported => P2PIdentity.IsSupported;

    /// <summary>X25519 不可用的原因；可用时返回空串。</summary>
    public static string X25519UnavailableReason => P2PIdentity.UnsupportedReason;

    /// <summary>
    /// 能否完成一次**双向都完整**的直连。为 false 时 <see cref="P2PTunnel"/> 仍可能可用：
    /// Android 能当房主被连入，只是不能当加入者连出去（见 <see cref="QuicListenSupported"/>）。
    /// </summary>
    public static bool TunnelReady => X25519Supported && QuicSupported;

    /// <summary>一行式摘要，直接贴进日志或关于页。</summary>
    public static string Summary
        => TunnelReady
            ? $"{OsName}：QUIC 与 X25519 均可用，支持完整直连"
            : QuicListenSupported && X25519Supported
                ? $"{OsName}：可作房主被连入；不能作加入者对外发起 QUIC 连接。X25519（内置实现）可用"
                : $"{OsName}：QUIC 不可用，隧道不可用；X25519（内置实现）可用，候选收集与 UDP 打洞仍可工作";

    private static OsFamily DetectOs()
    {
        // Android 必须排在 Linux 前面：OperatingSystem.IsLinux() 在 Android 上也返回 true，
        // 判反了就会把手机报成 Linux，然后给出一条「apt install libmsquic」这种没法执行的建议。
        if (OperatingSystem.IsAndroid()) return OsFamily.Android;
        if (OperatingSystem.IsWindows()) return OsFamily.Windows;
        if (OperatingSystem.IsLinux()) return OsFamily.Linux;
        if (OperatingSystem.IsMacOS()) return OsFamily.MacOS;
        return OsFamily.Unknown;
    }

    private static bool ProbeQuicListen()
    {
        try { return System.Net.Quic.QuicListener.IsSupported; }
        catch { return false; }
    }

    /// <summary>
    /// 发起方向能不能用。注意 <c>QuicListener.IsSupported</c> 在 Android 上返回 true 会误导 ——
    /// 它只说明 MsQuic 加载成功，不说明证书校验能走通。这一条是实测出来的平台缺口。
    /// </summary>
    private static bool ProbeQuicConnect()
    {
        if (!QuicListenSupported) return false;
        if (Os == OsFamily.Android) return false;
        return true;
    }

    private static string BuildQuicConnectReason()
    {
        if (QuicConnectSupported) return "";
        // 能监听、但不能连出去 —— 目前只有 Android 会落到这里
        if (QuicListenSupported) return AndroidConnectGap;
        return BuildQuicReason();
    }

    /// <summary>
    /// 按平台给出**可操作**的原因。原先所有平台共用一句「需要 Windows 11」，
    /// 在 Linux 上等于什么也没说，在 macOS 上更是误导。
    /// </summary>
    private static string BuildQuicReason()
    {
        if (QuicSupported) return "";
        // 能监听、连不出去：把话说明白，别让人误以为整个 QUIC 都废了
        if (QuicListenSupported) return "监听方向可用，但无法作为加入者发起连接。" + AndroidConnectGap;
        return Os switch
        {
            OsFamily.Windows =>
                "MsQuic 不可用。需要 Windows 10 1809+ 或 Windows 11，并使用官方 .NET 运行时" +
                "（自带 msquic.dll）；精简版运行时或缺失系统组件时会退化为不可用。",
            OsFamily.Linux =>
                "MsQuic 未安装。Debian/Ubuntu: sudo apt install libmsquic；" +
                "RHEL/Fedora: sudo dnf install libmsquic；装完无需重启程序。",
            OsFamily.MacOS =>
                ".NET 的 QUIC 依赖 MsQuic，而 MsQuic 官方不提供 macOS 版本，" +
                "因此 macOS 上 QuicListener.IsSupported 恒为 false。" +
                "隧道功能不可用，但候选收集、UDP 打洞与握手码仍可正常工作。",
            OsFamily.Android =>
                "Android 上 .NET 不随运行时附送 libmsquic，需要把交叉编译的 libmsquic.so 打进 APK" +
                "（放进 lib/<abi>/ 即可被 .NET 自动探测到），在此之前连监听也不可用。" +
                "打进去之后监听可用，但发起连接仍受下述限制：" + AndroidConnectGap,
            _ =>
                "当前系统无法加载 .NET QUIC（MsQuic）。请确认运行时附带 libmsquic，" +
                "并检查系统防火墙是否放行 UDP。"
        };
    }
}
