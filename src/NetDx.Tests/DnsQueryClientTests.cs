using System.Net;
using System.Net.Sockets;
using NetDx.Core.Dns;
using Xunit;

namespace NetDx.Tests;

public sealed class DnsQueryClientTests
{
    [Fact]
    public async Task Explicit_resolver_query_returns_typed_answer()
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
                RecursionAvailable = true
            };
            response.Questions.AddRange(query.Questions);
            response.Answers.Add(new DnsRecord
            {
                Name = "unit.test",
                Type = DnsRecordType.A,
                Ttl = 30,
                Data = IPAddress.Parse("192.0.2.44").GetAddressBytes()
            });
            var bytes = response.ToBytes();
            await server.SendAsync(bytes, request.RemoteEndPoint, cancellation.Token);
        }, cancellation.Token);

        var result = await new DnsQueryClient().QueryAsync("unit.test", DnsRecordType.A,
            serverEndpoint.Address, TimeSpan.FromSeconds(3), cancellation.Token, serverEndpoint.Port);
        await responder;

        Assert.Equal("NoError", result.ResponseCode);
        var answer = Assert.Single(result.AnswerRecords);
        Assert.Equal("192.0.2.44", answer.Decoded["address"]);
    }
}
