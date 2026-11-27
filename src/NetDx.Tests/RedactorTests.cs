using System.Text.Json;
using NetDx.Core.Redaction;
using Xunit;

namespace NetDx.Tests;

public sealed class RedactorTests
{
    [Fact]
    public void Json_redaction_masks_headers_query_parameters_and_named_secrets()
    {
        const string input = """{"headers":{"Authorization":"Bearer abc.def","Cookie":"sid=secret"},"url":"https://user:pass@example.test/path?token=abc&keep=yes","password":"p4ss","note":"ordinary text"}""";
        var output = new Redactor().RedactJson(input);
        using var document = JsonDocument.Parse(output);
        var root = document.RootElement;

        Assert.Equal("REDACTED", root.GetProperty("headers").GetProperty("Authorization").GetString());
        Assert.Equal("REDACTED", root.GetProperty("headers").GetProperty("Cookie").GetString());
        Assert.Equal("REDACTED", root.GetProperty("password").GetString());
        var url = root.GetProperty("url").GetString()!;
        Assert.DoesNotContain("user:pass", url, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("token=REDACTED", url, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("keep=yes", url, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("ordinary text", root.GetProperty("note").GetString());
    }

    [Fact]
    public void Json_redaction_preserves_prose_that_merely_looks_like_a_uri()
    {
        const string routeDetail = "Ethernet: source 192.168.100.66, next hop 192.168.100.1, prefix 0.0.0.0/0.";
        const string input = """{"detail":"Ethernet: source 192.168.100.66, next hop 192.168.100.1, prefix 0.0.0.0/0."}""";
        var output = new Redactor().RedactJson(input);
        using var document = JsonDocument.Parse(output);

        Assert.Equal(routeDetail, document.RootElement.GetProperty("detail").GetString());
    }
}
