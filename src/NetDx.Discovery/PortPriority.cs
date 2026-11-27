namespace NetDx.Discovery;

/// <summary>
/// Splits the TCP port space into a short list of the ports most often in use and the
/// remainder. The complete discovery stage probes the short list first so a usable result
/// appears quickly, then keeps working through the rest in the background.
/// </summary>
public static class PortPriority
{
    /// <summary>The 100 ports most commonly used by servers and management interfaces.</summary>
    public static IReadOnlyList<int> Top100 { get; } = new int[]
    {
        21, 22, 23, 25, 53, 67, 68, 69, 80, 88, 110, 111, 123, 135, 139, 143,
        161, 389, 443, 445, 464, 514, 515, 554, 587, 631, 636, 873, 993, 995,
        1433, 1434, 1521, 1883, 2049, 2181, 2375, 2376, 3000, 3001, 3128, 3268, 3269, 3306, 3389, 4443,
        4444, 5000, 5001, 5432, 5433, 5601, 5671, 5672, 5900, 5985, 5986, 6379, 6667,
        7001, 7002, 7077, 8000, 8008, 8009, 8080, 8081, 8181, 8282, 8383, 8443, 8484, 8585,
        8686, 8787, 8888, 8899, 9000, 9001, 9090, 9091, 9100, 9101, 9200, 9300, 9443, 10443, 11211,
        27017, 28017, 29015, 32768, 49152, 49153, 49154, 49155, 49156, 49157, 50000, 50070
    }.Distinct().OrderBy(port => port).ToArray();

    /// <summary>Every port of the range except the prioritized ones.</summary>
    public static IReadOnlyList<int> Remaining(int first = 1, int last = 65535)
        => Enumerable.Range(first, last - first + 1).Where(port => !Top100.Contains(port)).ToArray();

    /// <summary>The full scan order: prioritized ports first, then everything else.</summary>
    public static IEnumerable<int> ScanOrder(int first = 1, int last = 65535)
    {
        foreach (var port in Top100)
            if (port >= first && port <= last) yield return port;
        foreach (var port in Remaining(first, last))
            yield return port;
    }
}
