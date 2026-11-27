using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

namespace NetDx.Core.Probe;

public enum TcpProbeState
{
    Open,
    Refused,
    Filtered,
    Unreachable,
    DnsFailure,
    Error
}

public sealed record TcpProbeResult
{
    public required string Target { get; init; }
    public required string? Address { get; init; }
    public required int Port { get; init; }
    public required TcpProbeState State { get; init; }
    public required double DurationMs { get; init; }
    public string? Detail { get; init; }
}

/// <summary>Unelevated, connect-based endpoint checks. This is not a raw SYN scanner.</summary>
public class EndpointProbe
{
    public static TcpProbeState ClassifySocketError(SocketError error) => error switch
    {
        SocketError.ConnectionRefused => TcpProbeState.Refused,
        SocketError.NetworkUnreachable or SocketError.HostUnreachable or SocketError.AddressNotAvailable => TcpProbeState.Unreachable,
        SocketError.TimedOut => TcpProbeState.Filtered,
        _ => TcpProbeState.Error
    };

    public virtual async Task<TcpProbeResult> ProbeTcpAsync(string target, int port, TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(target)) throw new ArgumentException("Target is required.", nameof(target));
        if (port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        if (timeout <= TimeSpan.Zero || timeout > TimeSpan.FromSeconds(30))
            throw new ArgumentOutOfRangeException(nameof(timeout), "Timeout must be between 0 and 30 seconds.");

        var started = Stopwatch.GetTimestamp();
        IPAddress[] addresses;
        using var resolutionTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        resolutionTimeout.CancelAfter(timeout);
        try
        {
            addresses = IPAddress.TryParse(target, out var literal)
                ? [literal]
                : await System.Net.Dns.GetHostAddressesAsync(target, resolutionTimeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return Result(null, TcpProbeState.DnsFailure, $"Name resolution timed out after {timeout.TotalMilliseconds:0} ms.");
        }
        catch (Exception ex) when (ex is SocketException or ArgumentException)
        {
            return Result(null, TcpProbeState.DnsFailure, ex.Message);
        }

        if (addresses.Length == 0) return Result(null, TcpProbeState.DnsFailure, "Target resolved to no addresses.");
        TcpProbeResult? last = null;
        foreach (var address in addresses)
        {
            cancellationToken.ThrowIfCancellationRequested();
            using var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutSource.CancelAfter(timeout);
            try
            {
                await socket.ConnectAsync(new IPEndPoint(address, port), timeoutSource.Token).ConfigureAwait(false);
                last = Result(address, TcpProbeState.Open, null);
                if (last.State == TcpProbeState.Open) return last;
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                last = Result(address, TcpProbeState.Filtered, $"Connection timed out after {timeout.TotalMilliseconds:0} ms.");
            }
            catch (SocketException ex)
            {
                var state = ClassifySocketError(ex.SocketErrorCode);
                last = Result(address, state, ex.SocketErrorCode.ToString());
                if (state == TcpProbeState.Refused) return last;
            }
        }
        return last ?? Result(null, TcpProbeState.Error, "No connection attempt completed.");

        TcpProbeResult Result(IPAddress? address, TcpProbeState state, string? detail) => new()
        {
            Target = target,
            Address = address?.ToString(),
            Port = port,
            State = state,
            DurationMs = Stopwatch.GetElapsedTime(started).TotalMilliseconds,
            Detail = detail
        };
    }
}
