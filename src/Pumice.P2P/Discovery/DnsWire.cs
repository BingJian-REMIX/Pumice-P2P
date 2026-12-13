using System.Net;
using System.Text;

namespace Pumice.P2P.Discovery;

/// <summary>
/// DNS 资源记录的原始形态：只解出头部，RData 留字节由调用方按类型再解。
/// <para>
/// <see cref="Target"/> 是 PTR / SRV 指向的域名。它**必须在这里解**：
/// 响应里的域名几乎总是压缩指针，指向报文内的绝对偏移，
/// 等切出 RData 再解析就已经脱离上下文，指针必然失效。
/// </para>
/// </summary>
internal readonly record struct DnsRecord(string Name, ushort Type, ushort Class, uint Ttl, byte[] RData, string? Target)
{
    /// <summary>mDNS 的 cache-flush 位（CLASS 的最高位）。</summary>
    public bool CacheFlush => (Class & 0x8000) != 0;

    public ushort RealClass => (ushort)(Class & 0x7FFF);
}

/// <summary>查询项。QU 位在 QCLASS 最高位，表示「请单播回我」。</summary>
internal readonly record struct DnsQuestion(string Name, ushort Type, ushort Class)
{
    public bool UnicastResponse => (Class & 0x8000) != 0;
    public ushort RealClass => (ushort)(Class & 0x7FFF);
}

internal sealed class DnsMessage
{
    public ushort Id { get; init; }
    public ushort Flags { get; init; }
    public bool IsResponse => (Flags & 0x8000) != 0;
    public List<DnsQuestion> Questions { get; } = new();
    public List<DnsRecord> Answers { get; } = new();
}

internal static class DnsType
{
    public const ushort A = 1;
    public const ushort PTR = 12;
    public const ushort TXT = 16;
    public const ushort AAAA = 28;
    public const ushort SRV = 33;

    public const ushort ClassIn = 1;
}

/// <summary>待写出的资源记录。RData 里的名字已被重新编码，不含压缩指针。</summary>
internal readonly record struct OutRecord(string Name, ushort Type, byte[] RData, uint Ttl, bool CacheFlush);

/// <summary>
/// 最小 DNS 报文编解码：只覆盖 mDNS 服务发现在用的那部分。
/// 读要处理压缩指针（响应里几乎必然出现），写不做压缩（报文小，省下的字节不值这个复杂度）。
/// </summary>
internal static class DnsWire
{
    public const int MulticastPort = 5353;
    public static readonly IPAddress MulticastV4 = IPAddress.Parse("224.0.0.251");

    private const int HeaderSize = 12;
    private const int MaxJumps = 32;
    private const uint DefaultTtl = 120;

    // ===== 读 =====

    public static bool TryParse(ReadOnlySpan<byte> data, out DnsMessage message)
    {
        message = null!;
        if (data.Length < HeaderSize) return false;

        var qdCount = ReadU16(data, 4);
        var anCount = ReadU16(data, 6);
        if (qdCount > 64 || anCount > 256) return false;      // 明显不是 mDNS，直接丢

        var msg = new DnsMessage { Id = ReadU16(data, 0), Flags = ReadU16(data, 2) };
        var offset = HeaderSize;

        for (var i = 0; i < qdCount; i++)
        {
            if (!TryReadName(data, ref offset, out var name) || offset + 4 > data.Length) return false;
            msg.Questions.Add(new DnsQuestion(name, ReadU16(data, offset), ReadU16(data, offset + 2)));
            offset += 4;
        }

        for (var i = 0; i < anCount; i++)
        {
            if (!TryReadName(data, ref offset, out var name) || offset + 10 > data.Length) return false;

            var type = ReadU16(data, offset);
            var cls = ReadU16(data, offset + 2);
            var ttl = ReadU32(data, offset + 4);
            var rdLength = ReadU16(data, offset + 8);
            offset += 10;

            if (offset + rdLength > data.Length) return false;

            // PTR / SRV 的目标域名就地解：压缩指针只在本报文内有意义。
            string? target = null;
            if (type == DnsType.PTR)
            {
                var p = offset;
                if (TryReadName(data, ref p, out var t)) target = t;
            }
            else if (type == DnsType.SRV && rdLength > 6)
            {
                var p = offset + 6;                        // 跳过 priority / weight / port
                if (TryReadName(data, ref p, out var t)) target = t;
            }

            msg.Answers.Add(new DnsRecord(name, type, cls, ttl, data.Slice(offset, rdLength).ToArray(), target));
            offset += rdLength;
        }

        message = msg;
        return true;
    }

    /// <summary>
    /// 读一个（可能被压缩的）域名。指针必须往前指，且限制跳转次数 ——
    /// 恶意的自指指针会让解析器原地打转，这在局域网里是真实存在的攻击面。
    /// </summary>
    private static bool TryReadName(ReadOnlySpan<byte> data, ref int offset, out string name)
    {
        name = "";
        var labels = new List<string>(4);
        var pos = offset;
        var jumped = false;
        var jumps = 0;

        while (true)
        {
            if (pos >= data.Length) return false;

            var len = data[pos];

            if (len == 0)
            {
                if (!jumped) offset = pos + 1;
                name = string.Join('.', labels);
                return true;
            }

            if ((len & 0xC0) == 0xC0)
            {
                if (pos + 1 >= data.Length) return false;
                var target = ((len & 0x3F) << 8) | data[pos + 1];
                if (!jumped)
                {
                    offset = pos + 2;
                    jumped = true;
                }
                if (target >= data.Length || ++jumps > MaxJumps) return false;
                pos = target;
                continue;
            }

            if ((len & 0xC0) != 0) return false;             // 0x40 / 0x80 是保留位
            if (pos + 1 + len > data.Length) return false;

            labels.Add(Encoding.UTF8.GetString(data.Slice(pos + 1, len)));
            pos += 1 + len;
            if (labels.Count > 32) return false;
        }
    }

    /// <summary>从一条已解出的 SRV 记录里取端口（RDATA 前 6 字节是 priority / weight / port）。</summary>
    public static bool TryReadSrvPort(byte[] rdata, out ushort port)
    {
        port = 0;
        if (rdata.Length < 6) return false;
        port = ReadU16(rdata, 4);
        return true;
    }

    /// <summary>从一条已解出的 TXT 记录里取 key=value 列表（每条是 1 字节长度前缀的 UTF-8）。</summary>
    public static List<KeyValuePair<string, string>> ReadTxt(byte[] rdata)
    {
        var result = new List<KeyValuePair<string, string>>(4);
        var pos = 0;

        while (pos < rdata.Length)
        {
            int len = rdata[pos++];
            if (pos + len > rdata.Length) break;

            var text = Encoding.UTF8.GetString(rdata, pos, len);
            pos += len;

            var eq = text.IndexOf('=');
            if (eq <= 0) continue;
            result.Add(new(text[..eq], text[(eq + 1)..]));
        }

        return result;
    }

    // ===== 写 =====

    /// <summary>构造查询。mDNS 里 ID 固定 0；<paramref name="unicastResponse"/> 置 QU 位。</summary>
    public static byte[] BuildQuery(string name, ushort type, bool unicastResponse)
    {
        var buf = new List<byte>(64);
        WriteU16(buf, 0);                                     // ID
        WriteU16(buf, 0);                                     // 标准查询
        WriteU16(buf, 1);                                     // QDCOUNT
        WriteU16(buf, 0);
        WriteU16(buf, 0);
        WriteU16(buf, 0);

        WriteName(buf, name);
        WriteU16(buf, type);
        WriteU16(buf, (ushort)(DnsType.ClassIn | (unicastResponse ? 0x8000 : 0)));

        return buf.ToArray();
    }

    /// <summary>构造响应（QR=1，AA=1，无问题段）。</summary>
    public static byte[] BuildResponse(IReadOnlyList<OutRecord> records)
    {
        var buf = new List<byte>(256);
        WriteU16(buf, 0);                                     // ID
        WriteU16(buf, 0x8400);                                // QR | AA
        WriteU16(buf, 0);                                     // QDCOUNT
        WriteU16(buf, (ushort)records.Count);                 // ANCOUNT
        WriteU16(buf, 0);
        WriteU16(buf, 0);

        foreach (var record in records)
        {
            WriteName(buf, record.Name);
            WriteU16(buf, record.Type);
            WriteU16(buf, (ushort)(DnsType.ClassIn | (record.CacheFlush ? 0x8000 : 0)));
            WriteU32(buf, record.Ttl);
            WriteU16(buf, (ushort)record.RData.Length);
            buf.AddRange(record.RData);
        }

        return buf.ToArray();
    }

    public static OutRecord Ptr(string name, string target, uint ttl = DefaultTtl)
        => new(name, DnsType.PTR, EncodeName(target), ttl, CacheFlush: false);

    public static OutRecord Srv(string name, ushort port, string target, uint ttl = DefaultTtl)
    {
        var rdata = new List<byte>(32);
        WriteU16(rdata, 0);                                   // priority
        WriteU16(rdata, 0);                                   // weight
        WriteU16(rdata, port);
        WriteName(rdata, target);
        return new(name, DnsType.SRV, rdata.ToArray(), ttl, CacheFlush: true);
    }

    public static OutRecord Txt(string name, IEnumerable<string> entries, uint ttl = DefaultTtl)
    {
        var rdata = new List<byte>(64);
        foreach (var entry in entries)
        {
            var bytes = Encoding.UTF8.GetBytes(entry);
            if (bytes.Length is 0 or > 255) continue;         // 单条 TXT 上限 255，超了就只能省掉
            rdata.Add((byte)bytes.Length);
            rdata.AddRange(bytes);
        }
        return new(name, DnsType.TXT, rdata.ToArray(), ttl, CacheFlush: true);
    }

    public static OutRecord Address(string name, IPAddress ip, uint ttl = DefaultTtl)
    {
        var bytes = ip.GetAddressBytes();
        var type = bytes.Length == 4 ? DnsType.A : DnsType.AAAA;
        return new(name, type, bytes, ttl, CacheFlush: true);
    }

    /// <summary>把域名编码成不带压缩指针的字节（结尾补 0）。</summary>
    private static byte[] EncodeName(string name)
    {
        var buf = new List<byte>(64);
        WriteName(buf, name);
        return buf.ToArray();
    }

    private static void WriteName(List<byte> buf, string name)
    {
        foreach (var label in name.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            var bytes = Encoding.UTF8.GetBytes(label);
            if (bytes.Length is 0 or > 63)
                throw new ArgumentException($"DNS label 长度非法（1–63 字节）：{label}", nameof(name));
            buf.Add((byte)bytes.Length);
            buf.AddRange(bytes);
        }
        buf.Add(0);
    }

    private static void WriteU16(List<byte> buf, ushort value)
    {
        buf.Add((byte)(value >> 8));
        buf.Add((byte)value);
    }

    private static void WriteU32(List<byte> buf, uint value)
    {
        buf.Add((byte)(value >> 24));
        buf.Add((byte)(value >> 16));
        buf.Add((byte)(value >> 8));
        buf.Add((byte)value);
    }

    private static ushort ReadU16(ReadOnlySpan<byte> data, int offset)
        => (ushort)((data[offset] << 8) | data[offset + 1]);

    private static uint ReadU32(ReadOnlySpan<byte> data, int offset)
        => ((uint)data[offset] << 24) | ((uint)data[offset + 1] << 16)
         | ((uint)data[offset + 2] << 8) | data[offset + 3];
}
