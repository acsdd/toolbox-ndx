using System.Globalization;
using System.Text.Json;

namespace NetDx.Core.Dns;

/// <summary>How a resolver attempt failed, as far as it can be classified from local evidence.</summary>
public enum DnsFailureKind
{
    Other,
    NameError,
    Timeout,
    ServerUnreachable
}

/// <summary>Classifies resolver failures so timeouts, NXDOMAIN and empty answers stay distinct outcomes.</summary>
public static class DnsFailureClassifier
{
    public static DnsFailureKind Classify(string? responseCode, string? errorId, string? message)
    {
        if (!string.IsNullOrWhiteSpace(responseCode)
            && responseCode.Equals("NameError", StringComparison.OrdinalIgnoreCase)) return DnsFailureKind.NameError;
        var combined = string.Join(" ", errorId, message);
        if (combined.Contains("DNS_NAME_DOES_NOT_EXIST", StringComparison.OrdinalIgnoreCase)
            || combined.Contains("name does not exist", StringComparison.OrdinalIgnoreCase)) return DnsFailureKind.NameError;
        if (combined.Contains("DNS_TIMEOUT", StringComparison.OrdinalIgnoreCase)
            || combined.Contains("did not respond", StringComparison.OrdinalIgnoreCase)
            || combined.Contains("timed out", StringComparison.OrdinalIgnoreCase)) return DnsFailureKind.Timeout;
        if (combined.Contains("DNS_SERVER_NOT_RESPONDING", StringComparison.OrdinalIgnoreCase)
            || combined.Contains("no such host", StringComparison.OrdinalIgnoreCase)) return DnsFailureKind.ServerUnreachable;
        return DnsFailureKind.Other;
    }
}

/// <summary>Structured outcome of the Windows DNS Client adapter script.</summary>
public sealed record WindowsResolverPayload(
    bool IsError,
    IReadOnlyList<DnsAnswerView> Records,
    string? ErrorId,
    string? Message,
    string? ResponseCode,
    DnsFailureKind FailureKind);

/// <summary>Parses the JSON emitted by the Windows DNS Client adapter script.</summary>
public static class WindowsResolverPayloadParser
{
    public static WindowsResolverPayload Parse(string stdout)
    {
        try
        {
            using var document = JsonDocument.Parse(stdout);
            var root = document.RootElement;

            if (root.ValueKind == JsonValueKind.Array)
                return new WindowsResolverPayload(false, ParseRecords(root), null, null, null, DnsFailureKind.Other);

            if (root.ValueKind != JsonValueKind.Object)
                throw new InvalidOperationException("The Windows DNS Client adapter returned an unexpected payload shape.");

            var isLegacy = root.TryGetProperty("name", out _) && !root.TryGetProperty("status", out _);
            if (isLegacy) return new WindowsResolverPayload(false, ParseRecords(root), null, null, null, DnsFailureKind.Other);

            var isError = root.TryGetProperty("status", out var statusElement)
                && statusElement.ValueKind == JsonValueKind.String
                && statusElement.GetString() == "error";
            var errorId = Text(root, "errorId");
            var message = Text(root, "message");
            var responseCode = Text(root, "rcode");
            var kind = isError ? DnsFailureClassifier.Classify(responseCode, errorId, message) : DnsFailureKind.Other;
            var records = root.TryGetProperty("records", out var recordsElement) && recordsElement.ValueKind == JsonValueKind.Array
                ? ParseRecords(recordsElement)
                : [];
            return new WindowsResolverPayload(isError, records, errorId, message, responseCode, kind);
        }
        catch (JsonException ex)
        {
            throw new InvalidOperationException("The Windows DNS Client adapter returned unreadable JSON.", ex);
        }
    }

    private static List<DnsAnswerView> ParseRecords(JsonElement container)
    {
        var items = container.ValueKind == JsonValueKind.Array
            ? container.EnumerateArray().ToArray()
            : [container];
        var records = new List<DnsAnswerView>();
        foreach (var item in items)
        {
            if (item.ValueKind != JsonValueKind.Object) continue;
            var itemName = Text(item, "name") ?? string.Empty;
            var itemType = NumericOrTextType(item) ?? string.Empty;
            var ttl = item.TryGetProperty("ttl", out var ttlValue) && ttlValue.TryGetUInt32(out var ttlResult) ? ttlResult : 0;
            var value = Text(item, "value") ?? string.Empty;
            var typeCode = Enum.TryParse<DnsRecordType>(itemType, true, out var parsedType) ? (ushort)parsedType : (ushort)0;
            var rawSection = Text(item, "section");
            var section = rawSection switch { "2" => "Authority", "3" => "Additional", _ => rawSection };
            var decoded = new Dictionary<string, object?> { ["value"] = value };
            if (typeCode == (ushort)DnsRecordType.A || typeCode == (ushort)DnsRecordType.AAAA) decoded["address"] = value;
            else if (typeCode == (ushort)DnsRecordType.CNAME) decoded["name"] = value;
            records.Add(new DnsAnswerView
            {
                Name = itemName,
                Type = itemType,
                TypeCode = typeCode,
                Ttl = ttl,
                Section = section,
                Decoded = decoded,
                RawDataBase64 = null
            });
        }
        return records;
    }

    private static string? Text(JsonElement element, string name)
        => element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    private static string? NumericOrTextType(JsonElement item)
    {
        if (!item.TryGetProperty("type", out var value)) return null;
        return value.ValueKind switch
        {
            JsonValueKind.String => value.GetString(),
            JsonValueKind.Number => ushort.TryParse(value.GetRawText(), NumberStyles.None, CultureInfo.InvariantCulture, out var code)
                ? ((DnsRecordType)code).ToString()
                : value.GetRawText(),
            _ => null
        };
    }
}
