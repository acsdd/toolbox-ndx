using System.Buffers.Binary;
using System.Net;
using System.Text;

namespace NetDx.Core.Dns;

/// <summary>Typed decoders for common DNS resource-data payloads.</summary>
public static class DnsRecordData
{
    public static bool TryParseIpv4(ReadOnlySpan<byte> data, out IPAddress? address)
    {
        address = null;
        if (data.Length != 4) return false;
        address = new IPAddress(data);
        return true;
    }

    public static bool TryParseIpv6(ReadOnlySpan<byte> data, out IPAddress? address)
    {
        address = null;
        if (data.Length != 16) return false;
        address = new IPAddress(data);
        return true;
    }

    /// <summary>
    /// Parses a domain name whose compression pointers, if any, are relative to
    /// this data slice. For names compressed against the full DNS packet, use the
    /// overload that also accepts the packet and the RDATA offset.
    /// </summary>
    public static bool TryParseName(ReadOnlySpan<byte> data, out string? name)
    {
        name = null;
        try
        {
            var parsed = DnsMessage.DecodeName(data, 0, out var consumed);
            if (consumed != data.Length) return false;
            name = parsed;
            return true;
        }
        catch (DnsFormatException)
        {
            return false;
        }
    }

    /// <summary>Parses an RDATA domain name with pointers into the containing DNS packet.</summary>
    public static bool TryParseName(ReadOnlySpan<byte> data, ReadOnlySpan<byte> packet, int packetOffset, out string? name)
    {
        name = null;
        try
        {
            var parsed = DnsMessage.DecodeName(packet, packetOffset, out var consumed);
            if (consumed != data.Length) return false;
            name = parsed;
            return true;
        }
        catch (DnsFormatException)
        {
            return false;
        }
    }

    public static bool TryParseMx(ReadOnlySpan<byte> data, out ushort preference, out string? exchange)
    {
        preference = 0;
        exchange = null;
        if (data.Length < 3) return false;
        preference = BinaryPrimitives.ReadUInt16BigEndian(data);
        try
        {
            var parsed = DnsMessage.DecodeName(data, 2, out var consumed);
            if (consumed != data.Length - 2) return false;
            exchange = parsed;
            return true;
        }
        catch (DnsFormatException)
        {
            preference = 0;
            return false;
        }
    }

    /// <summary>Parses MX RDATA whose exchange name may point anywhere in the packet.</summary>
    public static bool TryParseMx(ReadOnlySpan<byte> data, ReadOnlySpan<byte> packet, int packetOffset,
        out ushort preference, out string? exchange)
    {
        preference = 0;
        exchange = null;
        if (data.Length < 3 || packetOffset < 0 || packetOffset > packet.Length - data.Length) return false;
        preference = BinaryPrimitives.ReadUInt16BigEndian(data);
        try
        {
            var parsed = DnsMessage.DecodeName(packet, packetOffset + 2, out var consumed);
            if (consumed != data.Length - 2) return false;
            exchange = parsed;
            return true;
        }
        catch (DnsFormatException)
        {
            preference = 0;
            return false;
        }
    }

    public static bool TryParseTxt(ReadOnlySpan<byte> data, out IReadOnlyList<string> values)
    {
        var result = new List<string>();
        values = result;
        var offset = 0;
        while (offset < data.Length)
        {
            var length = data[offset++];
            if (offset > data.Length - length)
            {
                values = Array.Empty<string>();
                return false;
            }
            result.Add(Encoding.UTF8.GetString(data.Slice(offset, length)));
            offset += length;
        }
        return true;
    }

    public static bool TryParseSrv(ReadOnlySpan<byte> data, out ushort priority, out ushort weight,
        out ushort port, out string? target)
    {
        priority = weight = port = 0;
        target = null;
        if (data.Length < 7) return false;
        priority = BinaryPrimitives.ReadUInt16BigEndian(data);
        weight = BinaryPrimitives.ReadUInt16BigEndian(data[2..]);
        port = BinaryPrimitives.ReadUInt16BigEndian(data[4..]);
        try
        {
            var parsed = DnsMessage.DecodeName(data, 6, out var consumed);
            if (consumed != data.Length - 6) return false;
            target = parsed;
            return true;
        }
        catch (DnsFormatException)
        {
            priority = weight = port = 0;
            return false;
        }
    }

    public static bool TryParseSoa(ReadOnlySpan<byte> data, out string? mname, out string? rname,
        out uint serial, out uint refresh, out uint retry, out uint expire, out uint minimum)
    {
        mname = rname = null;
        serial = refresh = retry = expire = minimum = 0;
        try
        {
            var first = DnsMessage.DecodeName(data, 0, out var firstLength);
            var secondOffset = firstLength;
            var second = DnsMessage.DecodeName(data, secondOffset, out var secondLength);
            var integersOffset = checked(secondOffset + secondLength);
            if (data.Length - integersOffset != 20) return false;

            mname = first;
            rname = second;
            serial = BinaryPrimitives.ReadUInt32BigEndian(data[integersOffset..]);
            refresh = BinaryPrimitives.ReadUInt32BigEndian(data[(integersOffset + 4)..]);
            retry = BinaryPrimitives.ReadUInt32BigEndian(data[(integersOffset + 8)..]);
            expire = BinaryPrimitives.ReadUInt32BigEndian(data[(integersOffset + 12)..]);
            minimum = BinaryPrimitives.ReadUInt32BigEndian(data[(integersOffset + 16)..]);
            return true;
        }
        catch (DnsFormatException)
        {
            mname = rname = null;
            serial = refresh = retry = expire = minimum = 0;
            return false;
        }
        catch (ArgumentOutOfRangeException)
        {
            return false;
        }
    }

    /// <summary>Parses SOA RDATA whose names may point elsewhere in the containing packet.</summary>
    public static bool TryParseSoa(ReadOnlySpan<byte> data, ReadOnlySpan<byte> packet, int packetOffset,
        out string? mname, out string? rname, out uint serial, out uint refresh, out uint retry, out uint expire, out uint minimum)
    {
        mname = rname = null;
        serial = refresh = retry = expire = minimum = 0;
        if (packetOffset < 0 || packetOffset > packet.Length - data.Length) return false;

        try
        {
            var first = DnsMessage.DecodeName(packet, packetOffset, out var firstLength);
            var secondPacketOffset = checked(packetOffset + firstLength);
            var second = DnsMessage.DecodeName(packet, secondPacketOffset, out var secondLength);
            var integerOffset = checked(firstLength + secondLength);
            if (data.Length - integerOffset != 20) return false;

            mname = first;
            rname = second;
            serial = BinaryPrimitives.ReadUInt32BigEndian(data[integerOffset..]);
            refresh = BinaryPrimitives.ReadUInt32BigEndian(data[(integerOffset + 4)..]);
            retry = BinaryPrimitives.ReadUInt32BigEndian(data[(integerOffset + 8)..]);
            expire = BinaryPrimitives.ReadUInt32BigEndian(data[(integerOffset + 12)..]);
            minimum = BinaryPrimitives.ReadUInt32BigEndian(data[(integerOffset + 16)..]);
            return true;
        }
        catch (DnsFormatException)
        {
            mname = rname = null;
            serial = refresh = retry = expire = minimum = 0;
            return false;
        }
    }

    public static bool TryParseCaa(ReadOnlySpan<byte> data, out byte flags, out string? tag, out string? value)
    {
        flags = 0;
        tag = value = null;
        if (data.Length < 2) return false;
        flags = data[0];
        var tagLength = data[1];
        if (data.Length < 2 + tagLength) return false;
        tag = Encoding.ASCII.GetString(data.Slice(2, tagLength));
        value = Encoding.UTF8.GetString(data[(2 + tagLength)..]);
        return true;
    }
}
