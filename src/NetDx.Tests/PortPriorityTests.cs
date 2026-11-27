using NetDx.Discovery;
using Xunit;

namespace NetDx.Tests;

public sealed class PortPriorityTests
{
    [Fact]
    public void The_prioritized_ports_are_a_hundred_distinct_common_ports()
    {
        Assert.Equal(100, PortPriority.Top100.Count);
        Assert.Equal(100, PortPriority.Top100.Distinct().Count());
        Assert.All(PortPriority.Top100, port => Assert.InRange(port, 1, 65535));
        Assert.Contains(22, PortPriority.Top100);
        Assert.Contains(443, PortPriority.Top100);
        Assert.Contains(3389, PortPriority.Top100);
    }

    [Fact]
    public void The_scan_order_puts_the_prioritized_ports_first_and_covers_every_port_once()
    {
        var order = PortPriority.ScanOrder().ToArray();

        Assert.Equal(65535, order.Length);
        Assert.Equal(65535, order.Distinct().Count());
        for (var index = 0; index < PortPriority.Top100.Count; index++)
            Assert.Equal(PortPriority.Top100[index], order[index]);

        var remaining = PortPriority.Remaining();
        Assert.Equal(65535 - PortPriority.Top100.Count, remaining.Count);
        Assert.Empty(remaining.Intersect(PortPriority.Top100));
        Assert.Contains(1024, remaining);
    }
}
