using System;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Threading;

namespace NetDx.UI;

public partial class App : Application
{
    private static string CrashLogPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "Toolbox-NetDx", "workbench-crash.log");

    protected override void OnStartup(StartupEventArgs e)
    {
        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
            WriteCrash(args.ExceptionObject as Exception);
        DispatcherUnhandledException += (_, args) =>
        {
            WriteCrash(args.Exception);
            args.Handled = true;
        };

        if (e.Args.Any(argument => argument.Equals("--self-test", StringComparison.OrdinalIgnoreCase)))
        {
            Shutdown(RunSelfTest() ? 0 : 1);
            return;
        }

        base.OnStartup(e);
        var window = new MainWindow();
        MainWindow = window;
        window.Show();
    }

    /// <summary>Headless verification used by the release packaging script.</summary>
    private static bool RunSelfTest()
    {
        var located = CliLocator.Locate();
        if (located is null) return false;
        if (ToolCatalog.All.Count == 0) return false;
        return File.Exists(Path.Combine(AppContext.BaseDirectory, "Toolbox-NetDx.Workbench.exe"))
            || !OperatingSystem.IsWindows();
    }

    private static void WriteCrash(Exception? exception)
    {
        if (exception is null) return;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(CrashLogPath)!);
            File.AppendAllText(CrashLogPath,
                "[" + DateTimeOffset.UtcNow.ToString("O") + "]" + Environment.NewLine
                + exception + Environment.NewLine + Environment.NewLine);
        }
        catch (IOException)
        {
            // A crash log must never mask the original failure.
        }
    }
}
