using System.Security.Cryptography;

namespace Pumice.P2P;

/// <summary>
/// 一次直连用的临时 X25519 身份（密钥对用完即弃，不落盘）。
/// <para>
/// 用途有二：① 公钥指纹给人眼核对（防连错人）；② 与对方的公钥派生会话密钥，
/// 用于在隧道建立后证明「我确实持有对应私钥」—— 截获两条握手码的第三方算不出共享秘密，
/// 因为它没有私钥。这正是无服务器方案里唯一能对抗「码被截获」的手段。
/// </para>
/// <para>
/// 为什么不用「把 nonce 拼起来当口令」：那样只要码泄漏就永久失守；
/// X25519 保证即使两头的公开信息全被看光，攻击者仍然算不出会话密钥。
/// </para>
/// <para>
/// 只用内置的纯托管实现（<see cref="Curve25519"/>），不再按平台分支：Android 的
/// ECDiffieHellman 根上没有 Montgomery 曲线，而 Windows CNG 又拒绝「只带 X 的公钥」
/// 与「导入 X25519 私钥」—— 两条系统路径没法在本机互相验证，双后端的一致性只能靠假设。
/// 统一到一套过了 RFC 7748 全向量的实现，代价是每次握手多约 0.5 ms。
/// </para>
/// </summary>
public sealed class P2PIdentity : IDisposable
{
    /// <summary>
    /// 公钥长度（字节）。线上一直传 64 字节 (u‖y)：Windows CNG 导入 Montgomery 公钥时
    /// 要求 X、Y 同时给出，保持这个长度老版本客户端不用改。
    /// </summary>
    public const int KeySize = 64;

    /// <summary>可接受的公钥长度：64（u‖y，本库与老版本都给这个）或 32（只有 u，取前半段即可）。</summary>
    public static bool IsValidPublicKey(byte[]? key) => key is { Length: 32 or 64 };

    /// <summary>nonce 长度（字节）。</summary>
    public const int NonceSize = 16;

    private static bool? _supported;
    private static string _unsupportedReason = "";

    private readonly byte[] _privateKey;   // 32 字节原始标量，clamp 在标量乘内部做

    private P2PIdentity(byte[] privateKey, byte[] publicKey)
    {
        _privateKey = privateKey;
        PublicKey = publicKey;
        Fingerprint = P2POffer.ComputeFingerprint(ToU32(publicKey));
    }

    /// <summary>raw 公钥（写进握手码给对方），64 字节 (u‖y)。</summary>
    public byte[] PublicKey { get; }

    /// <summary>6 位指纹，UI 上给双方人工核对。按 32 字节 u 计算，长度不同也核得上。</summary>
    public string Fingerprint { get; }

    /// <summary>内置 X25519 是否可用（进程内跑一遍 RFC 7748 向量，正常平台恒为 true）。</summary>
    public static bool IsSupported => _supported ??= Probe(out _unsupportedReason);

    /// <summary>不支持时的原因（写日志用）。</summary>
    public static string UnsupportedReason => IsSupported ? "" : _unsupportedReason;

    /// <summary>创建临时身份；内置实现异常时返回 null（调用方给出明确提示，不要静默降级）。</summary>
    public static P2PIdentity? TryCreate()
    {
        if (!IsSupported) return null;
        try
        {
            var priv = new byte[Curve25519.KeySize];
            RandomNumberGenerator.Fill(priv);
            return new P2PIdentity(priv, Curve25519.PublicKey64(priv));
        }
        catch
        {
            return null;
        }
    }

    /// <summary>生成 nonce（requester/ responder 各自生成，一并作为 HKDF 盐）。</summary>
    public static byte[] NewNonce()
    {
        var n = new byte[NonceSize];
        RandomNumberGenerator.Fill(n);
        return n;
    }

    /// <summary>
    /// 派生会话密钥：HKDF-SHA256(SHA256(X25519(自己私钥, 对方公钥)), salt = offer.nonce‖answer.nonce)。
    /// 两边都调用它可得到同一个密钥（各自私钥 + 对方公钥），用于隧道内的挑战—响应认证。
    /// </summary>
    public byte[] DeriveSessionSecret(byte[] peerPublicKey, byte[] offerNonce, byte[] answerNonce)
    {
        ArgumentNullException.ThrowIfNull(peerPublicKey);
        if (!IsValidPublicKey(peerPublicKey))
            throw new ArgumentException("公钥必须是 32 或 64 字节", nameof(peerPublicKey));

        var shared = Curve25519.ScalarMult(_privateKey, ToU32(peerPublicKey));

        // 先过一遍 SHA256 再进 HKDF：这是老版本 ECDiffieHellman.DeriveKeyFromHash(SHA256) 的口径，
        // 保持它，老客户端与新客户端派生出的会话密钥才一致。
        var secret = SHA256.HashData(shared);

        var salt = new byte[(offerNonce?.Length ?? 0) + (answerNonce?.Length ?? 0)];
        if (offerNonce is { Length: > 0 }) offerNonce.CopyTo(salt, 0);
        if (answerNonce is { Length: > 0 }) answerNonce.CopyTo(salt, offerNonce?.Length ?? 0);

        return HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, 32, salt, System.Text.Encoding.UTF8.GetBytes("chert-p2p"));
    }

    /// <summary>挑战—响应：证明「我持有私钥」而不泄露密钥本身。</summary>
    public static byte[] Answer(byte[] sessionSecret, byte[] challenge)
        => HMACSHA256.HashData(sessionSecret, Concat(Utf8("chert-p2p-auth"), challenge));

    /// <summary>固定时间比较两条响应（不要用 SequenceEqual，比较耗时也会被侧信道区分出来）。</summary>
    public static bool Verify(byte[] expected, byte[] actual)
        => CryptographicOperations.FixedTimeEquals(expected, actual);

    public void Dispose() => CryptographicOperations.ZeroMemory(_privateKey);

    // ===== 内部 =====

    /// <summary>把 64 字节 (u‖y) 或 32 字节压成 32 字节 u 坐标。</summary>
    private static byte[] ToU32(byte[] publicKey)
        => publicKey.Length == 32 ? publicKey : publicKey[..32];

    private static bool Probe(out string reason)
    {
        try
        {
            reason = SelfTest();
            return reason.Length == 0;
        }
        catch (Exception ex)
        {
            reason = ex.Message;
            return false;
        }
    }

    /// <summary>
    /// 用 RFC 7748 §5.2 的第一组向量校内置实现；返回空串表示通过。
    /// 不能只测「两个身份能派生出同一个密钥」—— 那种自洽测试对同一个 bug 免疫。
    /// </summary>
    private static string SelfTest()
    {
        var scalar = Convert.FromHexString("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        var u = Convert.FromHexString("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        var expected = Convert.FromHexString("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");

        var got = Curve25519.ScalarMult(scalar, u);
        if (!got.AsSpan().SequenceEqual(expected)) return "内置 X25519 未通过 RFC 7748 向量";

        // 顺带验 (u‖y) 编码：u 部分必须等于「私钥对基点做标量乘」的结果，y 部分必须能补出来
        var pub = Curve25519.PublicKey64(scalar);
        if (pub.Length != KeySize) return "公钥编码长度不对";
        if (!pub.AsSpan(0, 32).SequenceEqual(Curve25519.PublicFromPrivate(scalar)))
            return "公钥 u 部分与标量乘结果不一致";

        return "";
    }

    private static byte[] Utf8(string s) => System.Text.Encoding.UTF8.GetBytes(s);

    private static byte[] Concat(byte[] a, byte[] b)
    {
        var r = new byte[a.Length + b.Length];
        a.CopyTo(r, 0);
        b.CopyTo(r, a.Length);
        return r;
    }
}
