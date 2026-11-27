using System;
using System.Threading;
using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using NetDx.UI;
using Xunit;

namespace NetDx.Tests;

public sealed class WorkbenchStartUpTests
{
    [Fact]
    public void Workbench_runs_local_doctor_and_keeps_controls_usable_across_layouts()
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext(Dispatcher.CurrentDispatcher));
                var window = new MainWindow { ShowActivated = false, ShowInTaskbar = false, Left = -16000, Top = 0 };
                try
                {
                    window.Show();
                    var preview = (TextBlock)window.FindName("CommandPreview");
                    Assert.Equal("tbndx doctor --json", preview.Text);
                    var run = (Button)window.FindName("RunButton");
                    run.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    var timer = System.Diagnostics.Stopwatch.StartNew();
                    while (!run.IsEnabled && timer.Elapsed < TimeSpan.FromSeconds(18))
                    {
                        window.Dispatcher.Invoke(() => { }, DispatcherPriority.Background);
                        Thread.Sleep(10);
                    }
                    Assert.True(run.IsEnabled, "The local Environment Doctor did not finish.");
                    var result = (TextBox)window.FindName("ReportBox");
                    using var envelope = JsonDocument.Parse(result.Text);
                    Assert.Equal("doctor", envelope.RootElement.GetProperty("command").GetString());
                    Assert.Equal(4, ((ItemsControl)window.FindName("DoctorFacts")).Items.Count);
                    Capture(window, "workbench-night.png");

                    var theme = (Button)window.FindName("ThemeButton");
                    if (!SystemParameters.HighContrast)
                    {
                        var night = ((SolidColorBrush)window.FindResource("canvas")).Color;
                        theme.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                        Assert.NotEqual(night, ((SolidColorBrush)window.FindResource("canvas")).Color);
                        Capture(window, "workbench-day.png");
                    }
                    window.Width = 720;
                    window.UpdateLayout();
                    Assert.Equal(1, Grid.GetRow((Grid)window.FindName("OutputPanels")));
                    Assert.Equal(ScrollBarVisibility.Auto, ((ScrollViewer)window.FindName("WorkbenchScroll")).VerticalScrollBarVisibility);
                }
                finally
                {
                    window.Close();
                }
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

    private static void Capture(Window window, string fileName)
    {
        var folder = Environment.GetEnvironmentVariable("NDX_PREVIEW_DIR");
        if (string.IsNullOrWhiteSpace(folder)) return;
        var content = (FrameworkElement)window.Content;
        window.UpdateLayout();
        var bounds = new Rect(new Point(), content.RenderSize);
        var drawing = new DrawingVisual();
        using (var context = drawing.RenderOpen())
        {
            context.DrawRectangle(window.Background, null, bounds);
            context.DrawRectangle(new VisualBrush(content), null, bounds);
        }
        var bitmap = new RenderTargetBitmap((int)Math.Ceiling(bounds.Width), (int)Math.Ceiling(bounds.Height), 96, 96, PixelFormats.Pbgra32);
        bitmap.Render(drawing);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        Directory.CreateDirectory(folder);
        using var file = File.Create(Path.Combine(folder, fileName));
        encoder.Save(file);
    }
}
