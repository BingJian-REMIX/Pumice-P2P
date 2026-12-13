using System.Net;
using Pumice.P2P.Discovery;
using Xunit;

namespace Pumice.P2P.Tests;

/// <summary>mDNS 报文编解码。这一层错了，发现功能会以「什么都找不到」的形式静默失败。</summary>
public class DnsWireTests
{
    [Fact]
    public void Query_RoundTrips_WithUnicastRequest()
    {
        var bytes = DnsWire.BuildQuery(LanDiscovery.DefaultServiceType, DnsType.PTR, unicastResponse: true);

        Assert.True(DnsWire.TryParse(bytes, out var message));
        Assert.False(message.IsResponse);

        var question = Assert.Single(message.Questions);
        Assert.Equal(LanDiscovery.DefaultServiceType, question.Name);
        Assert.Equal(DnsType.PTR, question.Type);
        Assert.True(question.UnicastResponse);
        Assert.Equal(DnsType.ClassIn, question.RealClass);
    }

    [Fact]
    public void Response_RoundTrips_WithSrvPortAndTargets()
    {
        const string instance = "abc123._pumice-p2p._udp.local";

        var records = new List<OutRecord>
        {
            DnsWire.Ptr(LanDiscovery.DefaultServiceType, instance),
            DnsWire.Srv(instance, 47810, "abc123.local"),
            DnsWire.Txt(instance, new[] { "pk=AAAA", "pt=47810", "cap=lc" })
        };

        Assert.True(DnsWire.TryParse(DnsWire.BuildResponse(records), out var message));
        Assert.True(message.IsResponse);
        Assert.Equal(3, message.Answers.Count);

        // 目标域名必须在解析时就解出来：它在原始报文里通常是压缩指针
        Assert.Equal(instance, message.Answers[0].Target);
        Assert.Equal("abc123.local", message.Answers[1].Target);

        Assert.True(DnsWire.TryReadSrvPort(message.Answers[1].RData, out var port));
        Assert.Equal(47810, port);

        var txt = DnsWire.ReadTxt(message.Answers[2].RData);
        Assert.Equal("AAAA", txt.Single(p => p.Key == "pk").Value);
        Assert.Equal("lc", txt.Single(p => p.Key == "cap").Value);
    }

    [Fact]
    public void CompressedNames_AreFollowed()
    {
        // 手工构造：第二条记录的名字用指针指回第一条（偏移 12），这是真实响应里的常态
        var buf = new List<byte>
        {
            0, 0, 0x84, 0x00,             // ID, flags = QR | AA
            0, 0, 0, 2,                   // QDCOUNT = 0, ANCOUNT = 2
            0, 0, 0, 0
        };

        const int nameOffset = 12;
        buf.AddRange(new byte[] { 1, (byte)'a', 5, (byte)'l', (byte)'o', (byte)'c', (byte)'a', (byte)'l', 0 });

        buf.AddRange(new byte[] { 0, (byte)DnsType.PTR, 0, 1, 0, 0, 0, 120 });
        var pointerTarget = new byte[] { 1, (byte)'b', 5, (byte)'l', (byte)'o', (byte)'c', (byte)'a', (byte)'l', 0 };
        buf.AddRange(new byte[] { 0, (byte)pointerTarget.Length });
        buf.AddRange(pointerTarget);

        buf.AddRange(new byte[] { 0xC0, nameOffset });                 // 压缩指针 → "a.local"
        buf.AddRange(new byte[] { 0, (byte)DnsType.TXT, 0, 1, 0, 0, 0, 120 });
        var txt = new byte[] { 4, (byte)'k', (byte)'=', (byte)'v', (byte)'v' };
        buf.AddRange(new byte[] { 0, (byte)txt.Length });
        buf.AddRange(txt);

        Assert.True(DnsWire.TryParse(buf.ToArray(), out var message));
        Assert.Equal(2, message.Answers.Count);
        Assert.Equal("a.local", message.Answers[1].Name);
        Assert.Equal("b.local", message.Answers[0].Target);
    }

    [Fact]
    public void SelfReferencingPointer_IsRejected()
    {
        // 指针指回自己所在的偏移：不设跳转上限的解析器会在这里原地打转
        var buf = new List<byte>
        {
            0, 0, 0x84, 0x00,
            0, 0, 0, 1,                   // ANCOUNT = 1
            0, 0, 0, 0
        };
        buf.AddRange(new byte[] { 0xC0, 12 });                          // 指回自己
        buf.AddRange(new byte[] { 0, (byte)DnsType.TXT, 0, 1, 0, 0, 0, 120, 0, 0 });

        Assert.False(DnsWire.TryParse(buf.ToArray(), out _));
    }

    [Fact]
    public void TruncatedPacket_IsRejectedInsteadOfThrowing()
    {
        var bytes = DnsWire.BuildResponse(new List<OutRecord>
        {
            DnsWire.Ptr(LanDiscovery.DefaultServiceType, "abc._pumice-p2p._udp.local")
        });

        for (var cut = 0; cut < bytes.Length; cut++)
            Assert.False(DnsWire.TryParse(bytes.AsSpan(0, cut), out _));
    }

    [Fact]
    public void Txt_IgnoresMalformedEntries()
    {
        // 长度前缀超过剩余字节、以及没有等号的条目都应被跳过，而不是抛异常
        var rdata = new byte[] { 4, (byte)'n', (byte)'o', (byte)'e', (byte)'q', 20, (byte)'x' };
        Assert.Empty(DnsWire.ReadTxt(rdata));
    }
}
