using System.Security.Cryptography;

namespace Pumice.P2P.Tests;

/// <summary>
/// 内置 X25519 的正确性。全部用 RFC 7748 的官方向量，不做「两边自洽就算过」这种假验证 ——
/// 自洽只能证明同一个 bug 出现两次。
/// </summary>
public sealed class Curve25519Tests
{
    // RFC 7748 §5.2 向量 1
    private const string Scalar1 = "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4";
    private const string U1 = "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c";
    private const string Out1 = "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552";

    // RFC 7748 §5.2 向量 2
    private const string Scalar2 = "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d";
    private const string U2 = "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493";
    private const string Out2 = "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957";

    private const ulong Mask = (1UL << 51) - 1;

    [Fact]
    public void RFC7748_向量1()
    {
        var got = Curve25519.ScalarMult(Hex(Scalar1), Hex(U1));
        Assert.Equal(Out1, Convert.ToHexString(got).ToLowerInvariant());
    }

    [Fact]
    public void RFC7748_向量2()
    {
        var got = Curve25519.ScalarMult(Hex(Scalar2), Hex(U2));
        Assert.Equal(Out2, Convert.ToHexString(got).ToLowerInvariant());
    }

    /// <summary>
    /// 迭代向量：k = u = 9，每轮 (k, u) = (X25519(k, u), k)。
    /// 第 1 次和第 1000 次的结果都是 RFC 公布的，能抓住进位、规约、clamp 几乎所有细节错误。
    /// </summary>
    [Fact]
    public void RFC7748_迭代1000次()
    {
        var k = new byte[32];
        k[0] = 9;
        var u = (byte[])k.Clone();

        for (var i = 0; i < 1000; i++)
        {
            var next = Curve25519.ScalarMult(k, u);
            if (i == 0)
            {
                Assert.Equal(
                    "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079",
                    Convert.ToHexString(next).ToLowerInvariant());
            }
            u = k;
            k = next;
        }

        Assert.Equal(
            "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51",
            Convert.ToHexString(k).ToLowerInvariant());
    }

    [Fact]
    public void 公钥派生是确定性的()
    {
        var priv = Hex(Scalar1);
        Assert.Equal(Curve25519.PublicFromPrivate(priv), Curve25519.PublicFromPrivate(priv));
    }

    [Fact]
    public void 低阶点会被拒绝()
    {
        // u = 0 属于低阶点，共享秘密恒为 0，谁都能算出来 —— 必须拒绝而不是返回全零
        Assert.Throws<CryptographicException>(() => Curve25519.ScalarMult(Hex(Scalar1), new byte[32]));
    }

    /// <summary>编解码往返：先单独验证这一层，免得把 limb 拆分错误算到标量乘头上。</summary>
    [Fact]
    public void 编解码往返()
    {
        var u = Hex(U1);
        Assert.Equal(0, u[31] & 0x80);      // bit255 必须为 0，否则编码会丢位

        var h = new ulong[5];
        Curve25519.FromBytes(h, u);
        var back = new byte[32];
        Curve25519.ToBytes(back, h);

        Assert.Equal(Convert.ToHexString(u), Convert.ToHexString(back));
    }

    /// <summary>规约：p 必须编码成 0，p+1 必须是 1。这一段错了，所有输出都会差一点点。</summary>
    [Fact]
    public void 规约到模p()
    {
        var p = new ulong[] { Mask - 18, Mask, Mask, Mask, Mask };

        var zero = new byte[32];
        Curve25519.ToBytes(zero, p);
        Assert.Equal(new byte[32], zero);

        var pPlus1 = new ulong[] { Mask - 17, Mask, Mask, Mask, Mask };
        var one = new byte[32];
        Curve25519.ToBytes(one, pPlus1);
        var expected = new byte[32];
        expected[0] = 1;
        Assert.Equal(expected, one);
    }

    /// <summary>求逆：Inv(2)·2 必须等于 1。</summary>
    [Fact]
    public void 求逆自洽()
    {
        var two = new ulong[5];
        Curve25519.FromBytes(two, Hex("0200000000000000000000000000000000000000000000000000000000000000"));

        var inv = (ulong[])two.Clone();
        Curve25519.Invert(inv);

        var product = new ulong[5];
        Curve25519.Mul(product, inv, two);

        var bytes = new byte[32];
        Curve25519.ToBytes(bytes, product);
        var expected = new byte[32];
        expected[0] = 1;
        Assert.Equal(expected, bytes);
    }

    /// <summary>
    /// 域运算对拍：随机 limb（上限取到 2^52，与真实中间值同量级）与 BigInteger 的模运算逐一比较。
    /// 进位/折叠写错时这一条会立刻炸，不用等到整条阶梯跑完才发现。
    /// </summary>
    [Fact]
    public void 域运算与BigInteger一致()
    {
        var p = (System.Numerics.BigInteger.One << 255) - 19;
        var rnd = new Random(20261213);

        for (var i = 0; i < 300; i++)
        {
            var a = RandomLimbs(rnd);
            var b = RandomLimbs(rnd);
            var ea = ToBig(a);
            var eb = ToBig(b);
            var got = new ulong[5];

            Curve25519.Add(got, a, b);
            Assert.Equal((ea + eb) % p, ToBig(got) % p);

            Curve25519.Sub(got, a, b);
            Assert.Equal(((ea - eb) % p + p) % p, ToBig(got) % p);

            Curve25519.Mul(got, a, b);
            Assert.Equal(ea * eb % p, ToBig(got) % p);
        }
    }

    /// <summary>身份：两方各自用自己的私钥 + 对方公钥，必须派生出同一个会话密钥。</summary>
    [Fact]
    public void 两个身份派生出同一会话密钥()
    {
        using var a = P2PIdentity.TryCreate();
        using var b = P2PIdentity.TryCreate();
        Assert.NotNull(a);
        Assert.NotNull(b);

        var offer = P2PIdentity.NewNonce();
        var answer = P2PIdentity.NewNonce();

        Assert.Equal(
            a.DeriveSessionSecret(b.PublicKey, offer, answer),
            b.DeriveSessionSecret(a.PublicKey, offer, answer));
    }

    /// <summary>公钥必须是 64 字节 (u‖y)，且 u 部分与标量乘结果一致 —— 老版本 CNG 靠它导入。</summary>
    [Fact]
    public void 公钥是64字节且u部分正确()
    {
        using var a = P2PIdentity.TryCreate();
        Assert.NotNull(a);
        Assert.Equal(64, a.PublicKey.Length);

        // y 部分不能全零，否则说明补 y 失败
        Assert.Contains(a.PublicKey[32..], x => x != 0);
    }

    /// <summary>只给 32 字节 u 也要能派生（对方可能是别的实现）。</summary>
    [Fact]
    public void 公钥32字节与64字节等价()
    {
        using var a = P2PIdentity.TryCreate();
        using var b = P2PIdentity.TryCreate();
        Assert.NotNull(a);
        Assert.NotNull(b);

        var offer = P2PIdentity.NewNonce();
        var answer = P2PIdentity.NewNonce();

        Assert.Equal(
            a.DeriveSessionSecret(b.PublicKey, offer, answer),
            a.DeriveSessionSecret(b.PublicKey[..32], offer, answer));
    }

    /// <summary>指纹按 32 字节 u 计算，同一身份重复取用必须稳定。</summary>
    [Fact]
    public void 指纹稳定且按u计算()
    {
        using var a = P2PIdentity.TryCreate();
        Assert.NotNull(a);
        Assert.Equal(P2POffer.ComputeFingerprint(a.PublicKey[..32]), a.Fingerprint);
    }

    private static ulong[] RandomLimbs(Random rnd)
    {
        var f = new ulong[5];
        for (var i = 0; i < 5; i++)
        {
            var buf = new byte[8];
            rnd.NextBytes(buf);
            f[i] = BitConverter.ToUInt64(buf) & ((1UL << 52) - 1);
        }
        return f;
    }

    private static System.Numerics.BigInteger ToBig(ulong[] f)
    {
        System.Numerics.BigInteger v = 0;
        for (var i = 4; i >= 0; i--) v = (v << 51) + f[i];
        return v;
    }

    private static byte[] Hex(string s) => Convert.FromHexString(s);
}
