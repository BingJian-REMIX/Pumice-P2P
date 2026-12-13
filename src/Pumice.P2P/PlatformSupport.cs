namespace Pumice.P2P;

// 这里必然要碰 QuicListener.IsSupported，而它被标注成仅在 windows/linux/osx 可用 ——
// 但「探测某个平台支不支持」本身就是跨平台代码该做的事，压掉这条分析器告警。
#pragma warning disable CA1416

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
    private static readonly Lazy<bool> _quic = new(ProbeQuic);
    private static readonly Lazy<string> _quicReason = new(BuildQuicReason);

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

    /// <summary>当前平台能否建立 QUIC 隧道（决定 <see cref="P2PTunnel"/> 是否可用）。</summary>
    public static bool QuicSupported => _quic.Value;

    /// <summary>QUIC 不可用的原因与处理办法；可用时返回空串。</summary>
    public static string QuicUnavailableReason => _quicReason.Value;

    /// <summary>能否做 X25519 密钥交换（内置纯托管实现，正常平台恒为 true）。</summary>
    public static bool X25519Supported => P2PIdentity.IsSupported;

    /// <summary>X25519 不可用的原因；可用时返回空串。</summary>
    public static string X25519UnavailableReason => P2PIdentity.UnsupportedReason;

    /// <summary>
    /// 能否完成一次完整直连。为 false 时 <see cref="P2PTunnel"/> 一定用不了，
    /// 但候选收集、打洞、握手码可能仍然可用（macOS 就属于这种）。
    /// </summary>
    public static bool TunnelReady => X25519Supported && QuicSupported;

    /// <summary>一行式摘要，直接贴进日志或关于页。</summary>
    public static string Summary
        => TunnelReady
            ? $"{OsName}：QUIC 与 X25519 均可用，支持完整直连"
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

    private static bool ProbeQuic()
    {
        try { return System.Net.Quic.QuicListener.IsSupported; }
        catch { return false; }
    }

    /// <summary>
    /// 按平台给出**可操作**的原因。原先所有平台共用一句「需要 Windows 11」，
    /// 在 Linux 上等于什么也没说，在 macOS 上更是误导。
    /// </summary>
    private static string BuildQuicReason()
    {
        if (QuicSupported) return "";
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
                ".NET for Android 不随运行时附送 libmsquic，MsQuic 官方也只支持 Windows 与 Linux" +
                "（Android 属于无保证的 best-effort）。隧道需要自行交叉编译 libmsquic.so 并打进 APK，" +
                "在此之前隧道功能不可用，候选收集、UDP 打洞与握手码仍可正常工作。",
            _ =>
                "当前系统无法加载 .NET QUIC（MsQuic）。请确认运行时附带 libmsquic，" +
                "并检查系统防火墙是否放行 UDP。"
        };
    }
}
