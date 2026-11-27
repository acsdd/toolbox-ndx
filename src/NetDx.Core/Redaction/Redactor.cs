using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace NetDx.Core.Redaction;

/// <summary>
/// Removes credentials from anything Toolbox-NetDx prints. Applied to every output path,
/// not only to exported bundles: a diagnostic tool that leaks a bearer token into
/// a log file is worse than one that never had it.
/// </summary>
public sealed partial class Redactor
{
    /// <summary>Replacement text. Deliberately plain so it survives URL re-encoding.</summary>
    public const string Mask = "REDACTED";

    private static readonly string[] SensitiveQueryNames =
    [
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "password",
        "secret",
        "client_secret",
        "key",
        "auth",
        "session"
    ];

    private static readonly HashSet<string> SensitiveHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Authorization",
        "Proxy-Authorization",
        "Cookie",
        "Set-Cookie",
        "X-Api-Key",
        "X-Auth-Token",
        "X-Csrf-Token"
    };

    /// <summary>Names of the redaction rules, reported in every envelope.</summary>
    public IReadOnlyList<string> AppliedRules { get; } =
    [
        "header.authorization",
        "header.cookie",
        "url.query.token",
        "url.userinfo",
        "text.authorization-scheme",
        "json.secret-fields"
    ];

    /// <summary>Masks a header value when the header is known to carry a credential.</summary>
    public string RedactHeader(string name, string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return value;
        }

        return SensitiveHeaders.Contains(name) ? Mask : value;
    }

    /// <summary>Masks credential-bearing query parameters and URL user information.</summary>
    public string RedactUrl(string url)
    {
        if (string.IsNullOrWhiteSpace(url))
        {
            return url;
        }

        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            return UserInfoRegex().Replace(url, $"$1:{Mask}@");
        }

        var builder = new UriBuilder(uri);

        if (!string.IsNullOrEmpty(builder.UserName) || !string.IsNullOrEmpty(builder.Password))
        {
            builder.UserName = string.Empty;
            builder.Password = string.Empty;
        }

        var query = uri.Query;
        if (!string.IsNullOrEmpty(query))
        {
            var pairs = query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries);
            for (var i = 0; i < pairs.Length; i++)
            {
                var separator = pairs[i].IndexOf('=');
                if (separator <= 0)
                {
                    continue;
                }

                var name = Uri.UnescapeDataString(pairs[i][..separator]);
                if (IsSensitiveQueryName(name))
                {
                    pairs[i] = $"{pairs[i][..separator]}={Mask}";
                }
            }

            builder.Query = string.Join('&', pairs);
        }

        return builder.Uri.AbsoluteUri;
    }

    /// <summary>Masks inline authorization schemes and URL user information in free text.</summary>
    public string RedactText(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return text;
        }

        var result = AuthorizationSchemeRegex().Replace(text, $"$1 {Mask}");
        return UserInfoRegex().Replace(result, $"$1:{Mask}@");
    }

    /// <summary>Redacts credentials recursively from serialized JSON before it is printed or exported.</summary>
    public string RedactJson(string json)
    {
        var root = JsonNode.Parse(json);
        RedactNode(root, null);
        return root?.ToJsonString(new JsonSerializerOptions { WriteIndented = false }) ?? "null";
    }

    private void RedactNode(JsonNode? node, string? propertyName)
    {
        if (node is JsonObject obj)
        {
            foreach (var key in obj.Select(pair => pair.Key).ToArray())
            {
                var value = obj[key];
                if (SensitiveHeaders.Contains(key) || IsSensitiveQueryName(key))
                {
                    obj[key] = Mask;
                    continue;
                }
                if (value is JsonValue scalar && scalar.TryGetValue<string>(out var text) && text is not null)
                {
                    obj[key] = RedactString(text);
                    continue;
                }
                RedactNode(value, key);
            }
        }
        else if (node is JsonArray array)
        {
            for (var index = 0; index < array.Count; index++) RedactNode(array[index], propertyName);
        }
    }

    // "Word: rest" strings such as a route detail ("Ethernet: source ...") parse as absolute
    // URIs with a custom scheme; re-rendering them through UriBuilder would lowercase the
    // scheme and percent-escape spaces. Only real network URLs go through RedactUrl.
    private static readonly HashSet<string> UrlSchemes = new(StringComparer.OrdinalIgnoreCase)
    {
        "http", "https", "ws", "wss", "ftp", "ftps", "ssh", "telnet", "smb"
    };

    private string RedactString(string value)
        => Uri.TryCreate(value, UriKind.Absolute, out var uri) && UrlSchemes.Contains(uri.Scheme)
            ? RedactUrl(value) : RedactText(value);

    private static bool IsSensitiveQueryName(string name)
    {
        var normalized = name.Replace('-', '_');
        foreach (var candidate in SensitiveQueryNames)
        {
            if (string.Equals(normalized, candidate, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    [GeneratedRegex(@"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/=]+")]
    private static partial Regex AuthorizationSchemeRegex();

    [GeneratedRegex(@"(?i)(://[^/\s:@]+):([^/\s@]+)@")]
    private static partial Regex UserInfoRegex();
}
