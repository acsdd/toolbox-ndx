using System;
using System.Threading;
using NetDx.UI;
using Xunit;

namespace NetDx.Tests;

public sealed class WorkbenchStartUpTests
{
    [Fact]
    public void Main_window_constructs_without_throwing()
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                var window = new MainWindow();
                window.Close();
            }
            catch (Exception ex)
            {
                failure = ex;
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(60)));
        if (failure is not null)
            throw new Xunit.Sdk.XunitException(failure.ToString());
    }
}
