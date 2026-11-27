using System.Buffers.Binary;
using System.Net;
using NetDx.Core.Dns;
using Xunit;

namespace NetDx.Tests;

public sealed class DnsMessageTests
{
    [Fact]
    public void Query_round_trips_question()
    {
        var original = new DnsMessage { Id = 0x1234 };
        original.Questions.Add(new DnsQuestion { Name = "www.example.com", Type = DnsRecordType.AAAA });

        var parsed = DnsMessage.Parse(original.ToBytes());

        Assert.Equal(original.Id, parsed.Id);
        Assert.Single(parsed.Questions);
        Assert.Equal("www.example.com", parsed.Questions[0].Name);
        Assert.Equal(DnsRecordType.AAAA, parsed.Questions[0].Type);
        Assert.Equal(DnsClass.In, parsed.Questions[0].Class);
    }

    [Fact]
    public void Response_decodes_compressed_answer_owner_name()
    {
        var packet = BuildResponseWithCompressedAAnswer();

        var parsed = DnsMessage.Parse(packet);

        Assert.Equal("example.com", Assert.Single(parsed.Questions).Name);
        var answer = Assert.Single(parsed.Answers);
        Assert.Equal("example.com", answer.Name);
        Assert.Equal(DnsRecordType.A, answer.Type);
        Assert.True(DnsRecordData.TryParseIpv4(answer.Data, out var address));
        Assert.Equal(IPAddress.Parse("203.0.113.9"), address);
        Assert.Equal("203.0.113.9", answer.Decoded["address"]);
    }

    [Fact]
    public void Truncated_header_throws_dns_format_exception()
    {
        Assert.Throws<DnsFormatException>(() => DnsMessage.Parse(new byte[11]));
    }

    [Fact]
    public void Compression_pointer_loop_is_rejected()
    {
        var packet = new byte[14];
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4), 1); // one question
        packet[12] = 0xC0;
        packet[13] = 0x0C; // points back to itself

        Assert.Throws<DnsFormatException>(() => DnsMessage.Parse(packet));
    }

    [Fact]
    public void Labels_longer_than_63_bytes_are_rejected_when_encoding()
    {
        var message = new DnsMessage();
        message.Questions.Add(new DnsQuestion { Name = new string('a', 64), Type = DnsRecordType.A });

        Assert.Throws<DnsFormatException>(() => message.ToBytes());
    }

    [Fact]
    public void Typed_record_data_readers_parse_common_types()
    {
        Assert.True(DnsRecordData.TryParseIpv4(new byte[] { 192, 0, 2, 5 }, out var ipv4));
        Assert.Equal(IPAddress.Parse("192.0.2.5"), ipv4);

        Assert.True(DnsRecordData.TryParseIpv6(IPAddress.Parse("2001:db8::5").GetAddressBytes(), out var ipv6));
        Assert.Equal(IPAddress.Parse("2001:db8::5"), ipv6);

        var mx = new byte[] { 0, 10, 4, (byte)'m', (byte)'a', (byte)'i', (byte)'l', 7,
            (byte)'e', (byte)'x', (byte)'a', (byte)'m', (byte)'p', (byte)'l', (byte)'e', 3,
            (byte)'c', (byte)'o', (byte)'m', 0 };
        Assert.True(DnsRecordData.TryParseMx(mx, out var preference, out var exchange));
        Assert.Equal((ushort)10, preference);
        Assert.Equal("mail.example.com", exchange);

        var txt = new byte[] { 3, (byte)'f', (byte)'o', (byte)'o', 4, (byte)'b', (byte)'a', (byte)'r', (byte)'!' };
        Assert.True(DnsRecordData.TryParseTxt(txt, out var textValues));
        Assert.Equal(new[] { "foo", "bar!" }, textValues);
    }

    private static byte[] BuildResponseWithCompressedAAnswer()
    {
        using var stream = new MemoryStream();
        Span<byte> header = stackalloc byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(header, 0xBEEF);
        BinaryPrimitives.WriteUInt16BigEndian(header[2..], 0x8180);
        BinaryPrimitives.WriteUInt16BigEndian(header[4..], 1);
        BinaryPrimitives.WriteUInt16BigEndian(header[6..], 1);
        stream.Write(header);

        stream.WriteByte(7);
        stream.Write("example"u8);
        stream.WriteByte(3);
        stream.Write("com"u8);
        stream.WriteByte(0);
        WriteUInt16(stream, (ushort)DnsRecordType.A);
        WriteUInt16(stream, (ushort)DnsClass.In);

        stream.WriteByte(0xC0);
        stream.WriteByte(0x0C); // answer owner points at question name at offset 12
        WriteUInt16(stream, (ushort)DnsRecordType.A);
        WriteUInt16(stream, (ushort)DnsClass.In);
        Span<byte> recordTail = stackalloc byte[6];
        BinaryPrimitives.WriteUInt32BigEndian(recordTail, 60);
        BinaryPrimitives.WriteUInt16BigEndian(recordTail[4..], 4);
        stream.Write(recordTail);
        stream.Write(new byte[] { 203, 0, 113, 9 });
        return stream.ToArray();
    }

    private static void WriteUInt16(Stream stream, ushort value)
    {
        Span<byte> bytes = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(bytes, value);
        stream.Write(bytes);
    }
}
