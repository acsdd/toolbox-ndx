using System.Buffers.Binary;
using System.Text;

namespace NetDx.Core.Dns;

public enum DnsRecordType : ushort
{
    Unknown = 0,
    A = 1,
    NS = 2,
    CNAME = 5,
    SOA = 6,
    PTR = 12,
    MX = 15,
    TXT = 16,
    AAAA = 28,
    SRV = 33,
    CAA = 257
}

public enum DnsClass : ushort
{
    Unknown = 0,
    In = 1,
    Any = 255
}

public enum DnsOpcode : byte
{
    Query = 0,
    IQuery = 1,
    Status = 2,
    Notify = 4,
    Update = 5
}

public enum DnsResponseCode : byte
{
    NoError = 0,
    FormatError = 1,
    ServerFailure = 2,
    NameError = 3,
    NotImplemented = 4,
    Refused = 5
}

public sealed record DnsQuestion
{
    public required string Name { get; init; }
    public DnsRecordType Type { get; init; }
    public DnsClass Class { get; init; } = DnsClass.In;
}

public sealed record DnsRecord
{
    public required string Name { get; init; }
    public required DnsRecordType Type { get; init; }
    public DnsClass Class { get; init; } = DnsClass.In;
    public uint Ttl { get; init; }
    public required byte[] Data { get; init; }
    /// <summary>Best-effort typed RDATA view; raw wire bytes remain available in <see cref="Data"/>.</summary>
    public IReadOnlyDictionary<string, object?> Decoded { get; init; } = new Dictionary<string, object?>();
}

public sealed class DnsFormatException : FormatException
{
    public DnsFormatException(string message) : base(message) { }
    public DnsFormatException(string message, Exception innerException) : base(message, innerException) { }
}

/// <summary>Encodes and parses DNS wire-format messages (RFC 1035).</summary>
public sealed class DnsMessage
{
    private const int HeaderLength = 12;
    private const int MaxRecordCount = 4096;
    private const int MaxNameLength = 255;
    private const int MaxCompressionJumps = 32;
    private static readonly Encoding Ascii = Encoding.ASCII;

    public ushort Id { get; set; }
    public bool IsResponse { get; set; }
    public DnsOpcode Opcode { get; set; } = DnsOpcode.Query;
    public bool Authoritative { get; set; }
    public bool Truncated { get; set; }
    public bool RecursionDesired { get; set; } = true;
    public bool RecursionAvailable { get; set; }
    public DnsResponseCode ResponseCode { get; set; } = DnsResponseCode.NoError;
    public List<DnsQuestion> Questions { get; } = [];
    public List<DnsRecord> Answers { get; } = [];
    public List<DnsRecord> Authorities { get; } = [];
    public List<DnsRecord> AdditionalRecords { get; } = [];

    public byte[] ToBytes()
    {
        ValidateCount(Questions.Count, nameof(Questions));
        ValidateCount(Answers.Count, nameof(Answers));
        ValidateCount(Authorities.Count, nameof(Authorities));
        ValidateCount(AdditionalRecords.Count, nameof(AdditionalRecords));

        using var stream = new MemoryStream();
        Span<byte> header = stackalloc byte[HeaderLength];
        BinaryPrimitives.WriteUInt16BigEndian(header, Id);
        BinaryPrimitives.WriteUInt16BigEndian(header[2..], BuildFlags());
        BinaryPrimitives.WriteUInt16BigEndian(header[4..], checked((ushort)Questions.Count));
        BinaryPrimitives.WriteUInt16BigEndian(header[6..], checked((ushort)Answers.Count));
        BinaryPrimitives.WriteUInt16BigEndian(header[8..], checked((ushort)Authorities.Count));
        BinaryPrimitives.WriteUInt16BigEndian(header[10..], checked((ushort)AdditionalRecords.Count));
        stream.Write(header);

        foreach (var question in Questions)
        {
            WriteName(stream, question.Name);
            WriteUInt16(stream, (ushort)question.Type);
            WriteUInt16(stream, (ushort)question.Class);
        }

        WriteRecords(stream, Answers);
        WriteRecords(stream, Authorities);
        WriteRecords(stream, AdditionalRecords);
        return stream.ToArray();
    }

    public static DnsMessage Parse(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < HeaderLength)
            throw new DnsFormatException($"DNS message header is truncated: expected {HeaderLength} bytes, got {bytes.Length}.");

        var flags = BinaryPrimitives.ReadUInt16BigEndian(bytes[2..]);
        var qd = BinaryPrimitives.ReadUInt16BigEndian(bytes[4..]);
        var an = BinaryPrimitives.ReadUInt16BigEndian(bytes[6..]);
        var ns = BinaryPrimitives.ReadUInt16BigEndian(bytes[8..]);
        var ar = BinaryPrimitives.ReadUInt16BigEndian(bytes[10..]);
        ValidateCount(qd, "question count");
        ValidateCount(an, "answer count");
        ValidateCount(ns, "authority count");
        ValidateCount(ar, "additional record count");

        var message = new DnsMessage
        {
            Id = BinaryPrimitives.ReadUInt16BigEndian(bytes),
            IsResponse = (flags & 0x8000) != 0,
            Opcode = (DnsOpcode)((flags >> 11) & 0x0F),
            Authoritative = (flags & 0x0400) != 0,
            Truncated = (flags & 0x0200) != 0,
            RecursionDesired = (flags & 0x0100) != 0,
            RecursionAvailable = (flags & 0x0080) != 0,
            ResponseCode = (DnsResponseCode)(flags & 0x000F)
        };

        var offset = HeaderLength;
        for (var i = 0; i < qd; i++)
        {
            var name = ReadName(bytes, ref offset);
            EnsureAvailable(bytes, offset, 4, "DNS question type and class");
            var type = (DnsRecordType)BinaryPrimitives.ReadUInt16BigEndian(bytes[offset..]);
            var @class = (DnsClass)BinaryPrimitives.ReadUInt16BigEndian(bytes[(offset + 2)..]);
            offset += 4;
            message.Questions.Add(new DnsQuestion { Name = name, Type = type, Class = @class });
        }

        ReadRecords(bytes, ref offset, an, message.Answers);
        ReadRecords(bytes, ref offset, ns, message.Authorities);
        ReadRecords(bytes, ref offset, ar, message.AdditionalRecords);

        if (offset != bytes.Length)
            throw new DnsFormatException($"DNS message contains {bytes.Length - offset} unexpected trailing byte(s).");

        return message;
    }

    private ushort BuildFlags()
    {
        var opcode = (ushort)Opcode;
        var rcode = (ushort)ResponseCode;
        if (opcode > 0x0F) throw new DnsFormatException("DNS opcode must fit in 4 bits.");
        if (rcode > 0x0F) throw new DnsFormatException("DNS response code must fit in 4 bits.");

        return (ushort)((IsResponse ? 0x8000 : 0)
            | (opcode << 11)
            | (Authoritative ? 0x0400 : 0)
            | (Truncated ? 0x0200 : 0)
            | (RecursionDesired ? 0x0100 : 0)
            | (RecursionAvailable ? 0x0080 : 0)
            | rcode);
    }

    private static void WriteRecords(Stream stream, IEnumerable<DnsRecord> records)
    {
        foreach (var record in records)
        {
            ArgumentNullException.ThrowIfNull(record.Data);
            if (record.Data.Length > ushort.MaxValue)
                throw new DnsFormatException("DNS resource-data payload exceeds the 65535-byte wire limit.");

            WriteName(stream, record.Name);
            WriteUInt16(stream, (ushort)record.Type);
            WriteUInt16(stream, (ushort)record.Class);
            var ttl = new byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(ttl, record.Ttl);
            stream.Write(ttl);
            WriteUInt16(stream, checked((ushort)record.Data.Length));
            stream.Write(record.Data);
        }
    }

    private static void ReadRecords(ReadOnlySpan<byte> bytes, ref int offset, ushort count, List<DnsRecord> destination)
    {
        for (var i = 0; i < count; i++)
        {
            var name = ReadName(bytes, ref offset);
            EnsureAvailable(bytes, offset, 10, "DNS resource record header");
            var type = (DnsRecordType)BinaryPrimitives.ReadUInt16BigEndian(bytes[offset..]);
            var @class = (DnsClass)BinaryPrimitives.ReadUInt16BigEndian(bytes[(offset + 2)..]);
            var ttl = BinaryPrimitives.ReadUInt32BigEndian(bytes[(offset + 4)..]);
            var dataLength = BinaryPrimitives.ReadUInt16BigEndian(bytes[(offset + 8)..]);
            offset += 10;
            EnsureAvailable(bytes, offset, dataLength, "DNS resource-data payload");
            var data = bytes.Slice(offset, dataLength).ToArray();
            destination.Add(new DnsRecord
            {
                Name = name,
                Type = type,
                Class = @class,
                Ttl = ttl,
                Data = data,
                Decoded = DecodeRecordData(type, data, bytes, offset)
            });
            offset += dataLength;
        }
    }

    private static void WriteName(Stream stream, string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        if (name == "." || name.Length == 0)
        {
            stream.WriteByte(0);
            return;
        }

        var normalized = name.EndsWith(".", StringComparison.Ordinal) ? name[..^1] : name;
        var totalLength = 1;
        foreach (var label in normalized.Split('.'))
        {
            if (label.Length == 0)
                throw new DnsFormatException($"DNS name '{name}' contains an empty label.");
            if (label.Length > 63)
                throw new DnsFormatException($"DNS label in '{name}' exceeds 63 bytes.");
            if (label.Any(ch => ch == '\0' || ch > 0x7F))
                throw new DnsFormatException($"DNS name '{name}' must use non-NUL ASCII labels (IDNs should be punycode).");
            var labelBytes = Ascii.GetBytes(label);
            totalLength += 1 + labelBytes.Length;
            if (totalLength > MaxNameLength)
                throw new DnsFormatException($"DNS name '{name}' exceeds the 255-byte wire limit.");
            stream.WriteByte((byte)labelBytes.Length);
            stream.Write(labelBytes);
        }
        stream.WriteByte(0);
    }

    private static string ReadName(ReadOnlySpan<byte> bytes, ref int offset)
    {
        var name = DecodeName(bytes, offset, out var consumed);
        offset += consumed;
        return name;
    }

    internal static string DecodeName(ReadOnlySpan<byte> bytes, int start, out int consumed)
    {
        if ((uint)start >= (uint)bytes.Length)
            throw new DnsFormatException("DNS name starts outside the message.");

        var labels = new List<string>();
        var position = start;
        var bytesConsumed = 0;
        var jumped = false;
        var jumps = 0;
        var expandedLength = 1;
        var visited = new HashSet<int>();

        while (true)
        {
            if ((uint)position >= (uint)bytes.Length)
                throw new DnsFormatException("DNS name is truncated before its terminator.");

            var length = bytes[position];
            if ((length & 0xC0) == 0xC0)
            {
                if (position + 1 >= bytes.Length)
                    throw new DnsFormatException("DNS compression pointer is truncated.");
                var pointer = ((length & 0x3F) << 8) | bytes[position + 1];
                if (pointer >= bytes.Length)
                    throw new DnsFormatException("DNS compression pointer points outside the message.");
                if (!jumped) bytesConsumed += 2;
                if (++jumps > MaxCompressionJumps || !visited.Add(pointer))
                    throw new DnsFormatException("DNS compression pointer loop or excessive indirection detected.");
                position = pointer;
                jumped = true;
                continue;
            }

            if ((length & 0xC0) != 0)
                throw new DnsFormatException("DNS name uses a reserved label encoding.");

            position++;
            if (!jumped) bytesConsumed++;
            if (length == 0) break;
            if (length > 63)
                throw new DnsFormatException("DNS label length exceeds 63 bytes.");
            if (position + length > bytes.Length)
                throw new DnsFormatException("DNS label extends beyond the available message.");

            expandedLength += length + 1;
            if (expandedLength > MaxNameLength)
                throw new DnsFormatException("Expanded DNS name exceeds the 255-byte wire limit.");

            var label = Ascii.GetString(bytes.Slice(position, length));
            if (label.Any(ch => ch == '\0' || ch > 0x7F))
                throw new DnsFormatException("DNS label contains an invalid non-ASCII byte.");
            labels.Add(label);
            position += length;
            if (!jumped) bytesConsumed += length;
        }

        consumed = bytesConsumed;
        return labels.Count == 0 ? "." : string.Join('.', labels);
    }

    private static IReadOnlyDictionary<string, object?> DecodeRecordData(DnsRecordType type, ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> packet, int packetOffset)
    {
        var decoded = new Dictionary<string, object?>(StringComparer.Ordinal);
        switch (type)
        {
            case DnsRecordType.A when DnsRecordData.TryParseIpv4(data, out var ipv4):
                decoded["address"] = ipv4?.ToString();
                break;
            case DnsRecordType.AAAA when DnsRecordData.TryParseIpv6(data, out var ipv6):
                decoded["address"] = ipv6?.ToString();
                break;
            case DnsRecordType.NS:
            case DnsRecordType.CNAME:
            case DnsRecordType.PTR:
                if (DnsRecordData.TryParseName(data, packet, packetOffset, out var name)) decoded["name"] = name;
                break;
            case DnsRecordType.MX:
                if (DnsRecordData.TryParseMx(data, packet, packetOffset, out var preference, out var exchange))
                {
                    decoded["preference"] = preference;
                    decoded["exchange"] = exchange;
                }
                break;
            case DnsRecordType.TXT:
                if (DnsRecordData.TryParseTxt(data, out var text)) decoded["strings"] = text;
                break;
            case DnsRecordType.SRV when DnsRecordData.TryParseSrv(data, out var priority, out var weight, out var port, out var target):
                decoded["priority"] = priority;
                decoded["weight"] = weight;
                decoded["port"] = port;
                decoded["target"] = target;
                break;
            case DnsRecordType.SOA when DnsRecordData.TryParseSoa(data, packet, packetOffset,
                     out var mname, out var rname, out var serial, out var refresh, out var retry, out var expire, out var minimum):
                decoded["mname"] = mname;
                decoded["rname"] = rname;
                decoded["serial"] = serial;
                decoded["refresh"] = refresh;
                decoded["retry"] = retry;
                decoded["expire"] = expire;
                decoded["minimum"] = minimum;
                break;
            case DnsRecordType.CAA when DnsRecordData.TryParseCaa(data, out var flags, out var tag, out var value):
                decoded["flags"] = flags;
                decoded["tag"] = tag;
                decoded["value"] = value;
                break;
        }

        return decoded;
    }

    private static void WriteUInt16(Stream stream, ushort value)
    {
        Span<byte> bytes = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(bytes, value);
        stream.Write(bytes);
    }

    private static void EnsureAvailable(ReadOnlySpan<byte> bytes, int offset, int count, string field)
    {
        if (offset < 0 || count < 0 || offset > bytes.Length - count)
            throw new DnsFormatException($"DNS message is truncated while reading {field}.");
    }

    private static void ValidateCount(int count, string field)
    {
        if (count > MaxRecordCount)
            throw new DnsFormatException($"DNS {field} exceeds the safety limit of {MaxRecordCount}.");
    }
}
