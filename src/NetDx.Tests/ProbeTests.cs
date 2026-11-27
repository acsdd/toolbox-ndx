using System.Net;
using System.Net.Sockets;
using NetDx.Core.Probe;
using Xunit;

namespace NetDx.Tests;

public sealed class ProbeTests
{
    [Fact]
    public async Task Tcp_probe_distinguishes_open_listener_and_nagios_format_is_standard()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var result = await new NagiosCheckService().CheckTcpAsync("127.0.0.1", port,
                TimeSpan.FromSeconds(2), warningMs: 1000, criticalMs: 3000);

            Assert.Equal(NagiosStatus.Ok, result.Status);
            Assert.Contains("TCP OK -", result.Summary);
            Assert.Contains("time=", result.FormatStdout());
            Assert.Contains(";1;3;0;", result.FormatStdout());
            Assert.Equal(0, result.ExitCode);
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public void Socket_errors_map_refused_filtered_and_unreachable_distinctly()
    {
        Assert.Equal(TcpProbeState.Refused, EndpointProbe.ClassifySocketError(SocketError.ConnectionRefused));
        Assert.Equal(TcpProbeState.Filtered, EndpointProbe.ClassifySocketError(SocketError.TimedOut));
        Assert.Equal(TcpProbeState.Unreachable, EndpointProbe.ClassifySocketError(SocketError.HostUnreachable));
    }
}
