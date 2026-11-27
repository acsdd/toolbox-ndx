using System.Net;
using NetDx.Core.Network;
using Xunit;

namespace NetDx.Tests;

public sealed class NetworkInventoryTests
{
    [Fact]
    public void Adapter_inventory_returns_a_non_null_list()
    {
        var adapters = new WindowsNetworkInventory().GetAdapters();
        Assert.NotNull(adapters);
        Assert.NotEmpty(adapters);
        Assert.All(adapters, adapter => Assert.False(string.IsNullOrWhiteSpace(adapter.Name)));
    }

    [Fact]
    public async Task Effective_route_lookup_returns_a_route_for_loopback()
    {
        var route = await new WindowsNetworkInventory().FindRouteAsync(IPAddress.Loopback.ToString());
        Assert.Equal(IPAddress.Loopback.ToString(), route.Destination);
        Assert.False(string.IsNullOrWhiteSpace(route.DestinationPrefix));
        Assert.False(string.IsNullOrWhiteSpace(route.InterfaceAlias));
    }
}
