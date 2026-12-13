using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Pumice.P2P;

/// <summary>
/// 纯托管的 X25519（RFC 7748），给系统不提供 Curve25519 的平台用 —— Android 是典型：
/// .NET 在 Android 上把 ECDiffieHellman 整个委托给 Java 的 <c>EC</c> KeyPairGenerator，
/// 那里没有 Montgomery 曲线的位置，<c>ECDiffieHellman.Create(curve25519)</c> 必然失败。
/// <para>
/// 为什么不用 BouncyCastle：本库对外的承诺是「零 NuGet 依赖」，
/// 为了一个 32 字节的标量乘引 4.7 MB 私钥库不划算。
/// </para>
/// <para>
/// 实现口径：5 个 51 位 limb（radix 2^51，恰好落在 <see cref="ulong"/> 里，
/// 用 <see cref="UInt128"/> 累加乘法），阶梯循环按 RFC 7748 §5 的伪代码，
/// 全程恒定时间 —— 标量是私钥，任何按比特分支的实现都会泄私钥。
/// </para>
/// </summary>
internal static class Curve25519
{
    /// <summary>公钥 / 私钥 / u 坐标的字节长度。</summary>
    public const int KeySize = 32;

    private const int Limbs = 5;
    private const ulong Mask = (1UL << 51) - 1;

    /// <summary>RFC 7748 的曲线常数 a24 = (A-2)/4。</summary>
    private const ulong A24 = 121665;

    /// <summary>基点 u=9（RFC 7748 §4.1）。</summary>
    private static readonly byte[] BasePoint = CreateBasePoint();

    /// <summary>用私钥算公钥：X25519(scalar, 9)。</summary>
    public static byte[] PublicFromPrivate(ReadOnlySpan<byte> privateKey) => ScalarMult(privateKey, BasePoint);

    /// <summary>
    /// 公钥的 (u‖y) 形式，共 64 字节。
    /// <para>
    /// 为什么不只发 32 字节 u：Windows CNG 导入 Montgomery 曲线公钥时强制要求 Q.X 与 Q.Y
    /// 同时给出（只给 X 会抛「Q.X and Q.Y, or D, must be specified」），
    /// 所以历史上线协议里双方一直是 64 字节。这里保持同样的长度，
    /// 老版本客户端不需要改动也能继续握手。
    /// </para>
    /// </summary>
    public static byte[] PublicKey64(ReadOnlySpan<byte> privateKey)
    {
        var u = PublicFromPrivate(privateKey);
        var y = ComputeY(u);
        var result = new byte[64];
        u.CopyTo(result, 0);
        y.CopyTo(result, 32);
        return result;
    }

    /// <summary>
    /// 由 u 求曲线上的 y：y² = u³ + 486662u² + u。
    /// 只用来把公钥凑成 CNG 认的 (X‖Y)；点本身在曲线上，取哪个根都对 ——
    /// 曲线关于 x 轴对称，两个根都合法，而 X25519 输出的 u 坐标不受影响。
    /// </summary>
    private static byte[] ComputeY(ReadOnlySpan<byte> uCoordinate)
    {
        var p = (System.Numerics.BigInteger.One << 255) - 19;
        var x = new System.Numerics.BigInteger(uCoordinate.ToArray(), isUnsigned: true, isBigEndian: false) % p;

        var v = (System.Numerics.BigInteger.ModPow(x, 3, p) + 486662 * x * x + x) % p;

        // p ≡ 5 (mod 8)，开方指数是 (p+3)/8；若结果平方不为 v，再乘 sqrt(-1) 换根
        var y = System.Numerics.BigInteger.ModPow(v, (p + 3) / 8, p);
        if (y * y % p != v)
        {
            var sqrtMinusOne = System.Numerics.BigInteger.ModPow(2, (p - 1) / 4, p);
            y = y * sqrtMinusOne % p;
        }
        if (y * y % p != v)
            throw new CryptographicException("公钥不在 Curve25519 上，无法补出 y 坐标");

        // 固定取偶数根，避免同一 u 在不同调用里给出不同 y
        if (!y.IsEven) y = p - y;

        var raw = y.ToByteArray(isUnsigned: true, isBigEndian: false);
        var result = new byte[KeySize];
        raw.AsSpan(0, Math.Min(raw.Length, KeySize)).CopyTo(result);
        return result;
    }

    /// <summary>
    /// 标量乘：X25519(scalar, u)。两边各自用自己的私钥 + 对方公钥调用，结果相同。
    /// </summary>
    public static byte[] ScalarMult(ReadOnlySpan<byte> scalar, ReadOnlySpan<byte> point)
    {
        if (scalar.Length != KeySize) throw new ArgumentException("私钥必须是 32 字节", nameof(scalar));
        if (point.Length != KeySize) throw new ArgumentException("公钥必须是 32 字节", nameof(point));

        // clamp：清低 3 位、清 bit255、置 bit254（RFC 7748 §5）
        Span<byte> k = stackalloc byte[KeySize];
        scalar.CopyTo(k);
        k[0] &= 248;
        k[31] &= 127;
        k[31] |= 64;

        Span<ulong> x1 = stackalloc ulong[Limbs];
        Span<ulong> x2 = stackalloc ulong[Limbs];
        Span<ulong> z2 = stackalloc ulong[Limbs];
        Span<ulong> x3 = stackalloc ulong[Limbs];
        Span<ulong> z3 = stackalloc ulong[Limbs];

        FromBytes(x1, point);

        // stackalloc 的内容是未定义的，必须显式清零：只写 x2[0]=1 的话，
        // 其余 4 个 limb 是栈上的垃圾值，整条阶梯从第一轮就是错的（这个坑踩过一次）。
        x2.Clear();
        x2[0] = 1;
        z2.Clear();

        x3.Clear();
        x1.CopyTo(x3);

        z3.Clear();
        z3[0] = 1;

        var swap = 0;
        for (var bit = 254; bit >= 0; bit--)
        {
            var kt = (k[bit >> 3] >> (bit & 7)) & 1;
            swap = LadderStep(x1, x2, z2, x3, z3, swap, kt);
        }

        Cswap(swap, x2, x3);
        Cswap(swap, z2, z3);

        Invert(z2);
        Mul(x2, x2, z2);

        var result = new byte[KeySize];
        ToBytes(result, x2);

        // 全零输出意味着对方公钥是低阶点（共享秘密为 0）。RFC 7748 §6.1 要求调用方拒绝，
        // 这里直接抛出，让上层不会拿着一个「谁都能算出来」的密钥继续握手。
        if (IsAllZero(result))
            throw new CryptographicException("X25519 结果为全零：对方公钥是低阶点，拒绝该密钥");
        return result;
    }

    /// <summary>
    /// 阶梯的一轮（RFC 7748 §5）。抽成独立方法是为了能单测单轮 ——
    /// 整条阶梯错了很难定位，一轮错了就直接对拍出来。
    /// </summary>
    internal static int LadderStep(Span<ulong> x1, Span<ulong> x2, Span<ulong> z2,
                                   Span<ulong> x3, Span<ulong> z3, int swap, int kt)
    {
        Span<ulong> a = stackalloc ulong[Limbs];
        Span<ulong> aa = stackalloc ulong[Limbs];
        Span<ulong> b = stackalloc ulong[Limbs];
        Span<ulong> bb = stackalloc ulong[Limbs];
        Span<ulong> e = stackalloc ulong[Limbs];
        Span<ulong> c = stackalloc ulong[Limbs];
        Span<ulong> d = stackalloc ulong[Limbs];
        Span<ulong> da = stackalloc ulong[Limbs];
        Span<ulong> cb = stackalloc ulong[Limbs];
        Span<ulong> t = stackalloc ulong[Limbs];

        swap ^= kt;
        Cswap(swap, x2, x3);
        Cswap(swap, z2, z3);
        swap = kt;

        Add(a, x2, z2);         // A  = x2 + z2
        Square(aa, a);          // AA = A²
        Sub(b, x2, z2);         // B  = x2 - z2
        Square(bb, b);          // BB = B²
        Sub(e, aa, bb);         // E  = AA - BB
        Add(c, x3, z3);         // C  = x3 + z3
        Sub(d, x3, z3);         // D  = x3 - z3
        Mul(da, d, a);          // DA = D·A
        Mul(cb, c, b);          // CB = C·B

        Add(t, da, cb);         // x3 = (DA + CB)²
        Square(x3, t);
        Sub(t, da, cb);         // z3 = x1·(DA - CB)²
        Square(t, t);
        Mul(z3, x1, t);

        Mul(x2, aa, bb);        // x2 = AA·BB
        MulSmall(t, e, A24);    // z2 = E·(AA + a24·E)
        Add(t, aa, t);
        Mul(z2, e, t);

        return swap;
    }

    // ===== 域运算（模 2^255-19，limb 基 2^51）=====

    internal static void Add(Span<ulong> h, ReadOnlySpan<ulong> f, ReadOnlySpan<ulong> g)
    {
        for (var i = 0; i < Limbs; i++) h[i] = f[i] + g[i];
    }

    /// <summary>
    /// 减法：加 2p 保证非负。p 的 limb 是 (2^51-19, 2^51-1 ×4)，
    /// 所以 2p 是 (2^52-38, 2^52-2 ×4)，加完每个 limb 仍小于 2^53，够乘法用。
    /// </summary>
    internal static void Sub(Span<ulong> h, ReadOnlySpan<ulong> f, ReadOnlySpan<ulong> g)
    {
        h[0] = f[0] + (2 * (Mask - 18)) - g[0];
        for (var i = 1; i < Limbs; i++) h[i] = f[i] + (2 * Mask) - g[i];
    }

    internal static void Mul(Span<ulong> h, ReadOnlySpan<ulong> f, ReadOnlySpan<ulong> g)
    {
        ulong f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];
        ulong g0 = g[0], g1 = g[1], g2 = g[2], g3 = g[3], g4 = g[4];

        // 2^255 ≡ 19 (mod p)，所以下标相加 >= 5 的项都折回来乘 19
        UInt128 t0 = (UInt128)f0 * g0 + 19 * ((UInt128)f1 * g4 + (UInt128)f2 * g3 + (UInt128)f3 * g2 + (UInt128)f4 * g1);
        UInt128 t1 = (UInt128)f0 * g1 + (UInt128)f1 * g0 + 19 * ((UInt128)f2 * g4 + (UInt128)f3 * g3 + (UInt128)f4 * g2);
        UInt128 t2 = (UInt128)f0 * g2 + (UInt128)f1 * g1 + (UInt128)f2 * g0 + 19 * ((UInt128)f3 * g4 + (UInt128)f4 * g3);
        UInt128 t3 = (UInt128)f0 * g3 + (UInt128)f1 * g2 + (UInt128)f2 * g1 + (UInt128)f3 * g0 + 19 * ((UInt128)f4 * g4);
        UInt128 t4 = (UInt128)f0 * g4 + (UInt128)f1 * g3 + (UInt128)f2 * g2 + (UInt128)f3 * g1 + (UInt128)f4 * g0;

        UInt128 carry;
        h[0] = (ulong)t0 & Mask; carry = t0 >> 51;
        t1 += carry; h[1] = (ulong)t1 & Mask; carry = t1 >> 51;
        t2 += carry; h[2] = (ulong)t2 & Mask; carry = t2 >> 51;
        t3 += carry; h[3] = (ulong)t3 & Mask; carry = t3 >> 51;
        t4 += carry; h[4] = (ulong)t4 & Mask; carry = t4 >> 51;

        // 最高位的进位折回 bit0：2^255 ≡ 19。这一步必须留在 UInt128 里 ——
        // carry 本身能到 2^55 量级，×19 就溢出 ulong 了，直接写 h[0] += (ulong)carry*19
        // 会静默丢高位（这个坑踩过一次，症状是结果整体偏 2^64 的整数倍）。
        var wrap = (UInt128)h[0] + carry * 19;
        h[0] = (ulong)wrap & Mask;
        h[1] += (ulong)(wrap >> 51);
    }

    internal static void Square(Span<ulong> h, ReadOnlySpan<ulong> f) => Mul(h, f, f);

    private static void MulSmall(Span<ulong> h, ReadOnlySpan<ulong> f, ulong small)
    {
        Span<ulong> s = stackalloc ulong[Limbs];
        s.Clear();
        s[0] = small;
        Mul(h, f, s);
    }

    /// <summary>条件交换：mask 全 0 或全 1，禁用分支，避免按标量比特泄露时间。</summary>
    internal static void Cswap(int swap, Span<ulong> a, Span<ulong> b)
    {
        var mask = (ulong)(-(long)swap);
        for (var i = 0; i < Limbs; i++)
        {
            var t = mask & (a[i] ^ b[i]);
            a[i] ^= t;
            b[i] ^= t;
        }
    }

    /// <summary>
    /// 求逆：z^(p-2)。指数 p-2 = 2^255-21 是公开常量，
    /// 按比特平方乘即可；时序只与公开指数有关，不泄露 z。
    /// </summary>
    internal static void Invert(Span<ulong> z)
    {
        // p-2 的低 64 位 = 全 1 清掉 bit2 与 bit4 → 0xFFFF_FFFF_FFFF_FFEB；
        // 中间两段全 1；最高段（bit192..254）是 63 个 1。
        ReadOnlySpan<ulong> exp = stackalloc ulong[]
        {
            0xFFFFFFFFFFFFFFEBUL, ulong.MaxValue, ulong.MaxValue, 0x7FFFFFFFFFFFFFFFUL
        };

        Span<ulong> r = stackalloc ulong[Limbs];
        r.Clear();
        r[0] = 1;

        for (var bit = 254; bit >= 0; bit--)
        {
            Square(r, r);
            if (((exp[bit >> 6] >> (bit & 63)) & 1) != 0) Mul(r, r, z);
        }
        r.CopyTo(z);
    }

    // ===== 编解码 =====

    /// <summary>32 字节小端 → 5 个 51 位 limb；bit255 按 RFC 要求丢弃。</summary>
    internal static void FromBytes(Span<ulong> h, ReadOnlySpan<byte> s)
    {
        h[0] = BinaryPrimitives.ReadUInt64LittleEndian(s) & Mask;
        h[1] = (BinaryPrimitives.ReadUInt64LittleEndian(s[6..]) >> 3) & Mask;
        h[2] = (BinaryPrimitives.ReadUInt64LittleEndian(s[12..]) >> 6) & Mask;
        h[3] = (BinaryPrimitives.ReadUInt64LittleEndian(s[19..]) >> 1) & Mask;
        h[4] = (BinaryPrimitives.ReadUInt64LittleEndian(s[24..]) >> 12) & Mask;
    }

    /// <summary>5 个 limb → 32 字节小端，先把值规约到 [0, p)。</summary>
    internal static void ToBytes(Span<byte> s, ReadOnlySpan<ulong> h)
    {
        ulong h0 = h[0], h1 = h[1], h2 = h[2], h3 = h[3], h4 = h[4];

        // 两轮进位把值压到 [0, 2^255-1]
        for (var round = 0; round < 2; round++)
        {
            h1 += h0 >> 51; h0 &= Mask;
            h2 += h1 >> 51; h1 &= Mask;
            h3 += h2 >> 51; h2 &= Mask;
            h4 += h3 >> 51; h3 &= Mask;
            h0 += 19 * (h4 >> 51); h4 &= Mask;
        }

        // 加 19：若原值 >= p，这一步会溢出到 bit255
        h0 += 19;
        h1 += h0 >> 51; h0 &= Mask;
        h2 += h1 >> 51; h1 &= Mask;
        h3 += h2 >> 51; h2 &= Mask;
        h4 += h3 >> 51; h3 &= Mask;
        h0 += 19 * (h4 >> 51); h4 &= Mask;

        // 再偏移 2^255，让「溢出与否」体现为最高位，最后截断掉它
        h0 += (1UL << 51) - 19;
        h1 += Mask;
        h2 += Mask;
        h3 += Mask;
        h4 += Mask;
        h1 += h0 >> 51; h0 &= Mask;
        h2 += h1 >> 51; h1 &= Mask;
        h3 += h2 >> 51; h2 &= Mask;
        h4 += h3 >> 51; h3 &= Mask;
        h4 &= Mask;

        // 51 位一段拼回 4 个 64 位字：h0(0-50) h1(51-101) h2(102-152) h3(153-203) h4(204-254)
        var w0 = h0 | (h1 << 51);
        var w1 = (h1 >> 13) | (h2 << 38);
        var w2 = (h2 >> 26) | (h3 << 25);
        var w3 = (h3 >> 39) | (h4 << 12);

        BinaryPrimitives.WriteUInt64LittleEndian(s, w0);
        BinaryPrimitives.WriteUInt64LittleEndian(s[8..], w1);
        BinaryPrimitives.WriteUInt64LittleEndian(s[16..], w2);
        BinaryPrimitives.WriteUInt64LittleEndian(s[24..], w3);
    }

    private static bool IsAllZero(ReadOnlySpan<byte> b)
    {
        var acc = 0;
        foreach (var x in b) acc |= x;
        return acc == 0;
    }

    private static byte[] CreateBasePoint()
    {
        var b = new byte[KeySize];
        b[0] = 9;
        return b;
    }
}
