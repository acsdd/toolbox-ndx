using System.Net;
using System.Net.Sockets;
using NetDx.Core.Dns;
using NetDx.Core.Model;
using Xunit;

namespace NetDx.Tests;

public sealed class DnsOutcomeTests
{
    [Fact]
    public void Resolver_error_payload_with_NameError_rcode_classifies_as_NXDOMAIN()
    {
        var payload = WindowsResolverPayloadParser.Parse(
            """{"status":"error","records":[],"errorId":"DNS_NAME_DOES_NOT_EXIST,Microsoft.DnsClient.Commands.ResolveDnsName","message":"missing.host : DNS name does not exist","rcode":"NameError"}""");

        Assert.True(payload.IsError);
        Assert.Equal(DnsFailureKind.NameError, payload.FailureKind);
        Assert.Equal("NameError", payload.ResponseCode);
        Assert.Empty(payload.Records);
    }

    [Fact]
    public void Resolver_error_payload_with_timeout_markers_classifies_as_timeout()
    {
        var payload = WindowsResolverPayloadParser.Parse(
            """{"status":"error","records":[],"errorId":"DNS_TIMEOUT,Microsoft.DnsClient.Commands.ResolveDnsName","message":"slow.host : The DNS server did not respond to the query.","rcode":null}""");

        Assert.True(payload.IsError);
        Assert.Equal(DnsFailureKind.Timeout, payload.FailureKind);
    }

    [Fact]
    public void Resolver_error_payload_with_unknown_markers_classifies_as_other()
    {
        var payload = WindowsResolverPayloadParser.Parse(
            """{"status":"error","records":[],"errorId":"DNS_OTHER,Microsoft.DnsClient.Commands.ResolveDnsName","message":"Something unusual happened.","rcode":null}""");

        Assert.True(payload.IsError);
        Assert.Equal(DnsFailureKind.Other, payload.FailureKind);
    }

    [Fact]
    public void Resolver_ok_payload_parses_records_and_stays_not_an_error()
    {
        var payload = WindowsResolverPayloadParser.Parse(
            """{"status":"ok","records":[{"name":"unit.test.","type":"A","ttl":30,"value":"192.0.2.7","section":"1"},{"name":"alias.test.","type":"CNAME","ttl":60,"value":"unit.test","section":"1"},{"name":"unit.test.","type":"NS","ttl":60,"value":"ns1.unit.test","section":"2"}],"errorId":null,"message":null,"rcode":null}""");

        Assert.False(payload.IsError);
        Assert.Equal(3, payload.Records.Count);
        Assert.Equal("192.0.2.7", payload.Records[0].Decoded["address"]);
        Assert.Equal(1, payload.Records[0].TypeCode);
        Assert.Equal("unit.test", payload.Records[1].Decoded["name"]);
        Assert.Equal("Authority", payload.Records[2].Section);
    }

    [Fact]
    public void Address_and_cname_keys_match_the_wire_resolver_shape_for_layered_diagnosis()
    {
        var payload = WindowsResolverPayloadParser.Parse(
            """{"status":"ok","records":[{"name":"unit.test.","type":1,"ttl":30,"value":"192.0.2.7","section":"1"},{"name":"unit.test.","type":28,"ttl":30,"value":"2001:db8::7","section":"1"}],"errorId":null,"message":null,"rcode":null}""");

        Assert.All(payload.Records, record => Assert.Contains("address", record.Decoded.Keys));
        Assert.Equal("2001:db8::7", payload.Records[1].Decoded["address"]);
    }

    [Fact]
    public void Resolver_ok_payload_with_no_records_is_the_empty_answer_outcome()
    {
        var payload = WindowsResolverPayloadParser.Parse(
            """{"status":"ok","records":[],"errorId":null,"message":null,"rcode":null}""");

        Assert.False(payload.IsError);
        Assert.Empty(payload.Records);
    }

    [Fact]
    public void Legacy_array_and_single_object_payloads_still_parse()
    {
        var array = WindowsResolverPayloadParser.Parse(
            """[{"name":"unit.test.","type":"A","ttl":30,"value":"192.0.2.7","section":"1"}]""");
        var single = WindowsResolverPayloadParser.Parse(
            """{"name":"unit.test.","type":"A","ttl":30,"value":"192.0.2.7","section":"1"}""");

        Assert.False(array.IsError);
        Assert.Single(array.Records);
        Assert.False(single.IsError);
        Assert.Single(single.Records);
    }

    [Fact]
    public void Numeric_record_type_from_the_resolver_maps_to_the_record_type_name()
    {
        var payload = WindowsResolverPayloadParser.Parse(
            """{"status":"ok","records":[{"name":"unit.test.","type":1,"ttl":30,"value":"192.0.2.7","section":"1"}],"errorId":null,"message":null,"rcode":null}""");

        Assert.False(payload.IsError);
        var record = Assert.Single(payload.Records);
        Assert.Equal("A", record.Type);
        Assert.Equal(1, record.TypeCode);
    }

    [Fact]
    public void Unreadable_resolver_payload_throws_a_readable_error()
    {
        Assert.Throws<InvalidOperationException>(() => WindowsResolverPayloadParser.Parse("not json at all"));
    }

    [Theory]
    [InlineData("NameError", null, null, DnsFailureKind.NameError)]
    [InlineData(null, "DNS_NAME_DOES_NOT_EXIST,Microsoft.DnsClient.Commands.ResolveDnsName", null, DnsFailureKind.NameError)]
    [InlineData(null, null, "DNS name does not exist for this zone.", DnsFailureKind.NameError)]
    [InlineData(null, "DNS_TIMEOUT,Microsoft.DnsClient.Commands.ResolveDnsName", null, DnsFailureKind.Timeout)]
    [InlineData(null, null, "The DNS server did not respond to the query.", DnsFailureKind.Timeout)]
    [InlineData(null, null, "No such host is known.", DnsFailureKind.ServerUnreachable)]
    [InlineData(null, null, null, DnsFailureKind.Other)]
    [InlineData("ServFail", null, "unrelated text", DnsFailureKind.Other)]
    public void Classifier_maps_local_evidence_to_outcome_kinds(string? responseCode, string? errorId, string? message,
        DnsFailureKind expected)
    {
        Assert.Equal(expected, DnsFailureClassifier.Classify(responseCode, errorId, message));
    }

    [Fact]
    public async Task Direct_resolver_NameError_reports_a_failed_verdict_with_a_name_error_finding()
    {
        using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var serverEndpoint = (IPEndPoint)server.Client.LocalEndPoint!;
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        var responder = Task.Run(async () =>
        {
            var request = await server.ReceiveAsync(cancellation.Token);
            var query = DnsMessage.Parse(request.Buffer);
            var response = new DnsMessage
            {
                Id = query.Id,
                IsResponse = true,
                RecursionDesired = query.RecursionDesired,
                RecursionAvailable = true,
                ResponseCode = DnsResponseCode.NameError
            };
            response.Questions.AddRange(query.Questions);
            await server.SendAsync(response.ToBytes(), request.RemoteEndPoint, cancellation.Token);
        }, cancellation.Token);

        var result = await new DnsQueryClient().QueryAsync("missing.test", DnsRecordType.A,
            serverEndpoint.Address, TimeSpan.FromSeconds(3), cancellation.Token, serverEndpoint.Port);
        await responder;

        Assert.Equal(Verdict.Failed, result.Verdict);
        Assert.Equal("NameError", result.ResponseCode);
        var finding = Assert.Single(result.Findings);
        Assert.Equal("DNS_NAMEERROR", finding.Code);
        Assert.Equal(Severity.Error, finding.Severity);
    }

    [Fact]
    public async Task Direct_resolver_ServerFailure_stays_inconclusive_with_a_resolver_finding()
    {
        using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var serverEndpoint = (IPEndPoint)server.Client.LocalEndPoint!;
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        var responder = Task.Run(async () =>
        {
            var request = await server.ReceiveAsync(cancellation.Token);
            var query = DnsMessage.Parse(request.Buffer);
            var response = new DnsMessage
            {
                Id = query.Id,
                IsResponse = true,
                RecursionDesired = query.RecursionDesired,
                ResponseCode = DnsResponseCode.ServerFailure
            };
            response.Questions.AddRange(query.Questions);
            await server.SendAsync(response.ToBytes(), request.RemoteEndPoint, cancellation.Token);
        }, cancellation.Token);

        var result = await new DnsQueryClient().QueryAsync("broken.test", DnsRecordType.A,
            serverEndpoint.Address, TimeSpan.FromSeconds(3), cancellation.Token, serverEndpoint.Port);
        await responder;

        Assert.Equal(Verdict.Inconclusive, result.Verdict);
        Assert.Equal(DnsResponseCode.ServerFailure.ToString(), result.ResponseCode);
        var finding = Assert.Single(result.Findings);
        Assert.Equal("DNS_" + DnsResponseCode.ServerFailure.ToString().ToUpperInvariant(), finding.Code);
    }
}
