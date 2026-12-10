using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Text.Json;
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Microsoft.Win32;

namespace NetDx.UI;

public partial class MainWindow : Window
{
    private readonly Dictionary<string, TextBox> _textFields = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, ComboBox> _comboFields = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, CheckBox> _toggleFields = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<Button> _toolButtons = [];
    private readonly CliProcessRunner _runner = new();
    private CancellationTokenSource? _cancellation;
    private ToolDefinition? _tool;
    private bool _running;
    private int _runSequence;
    private TextBox? _activeTerminal;
    private TextBox? _activeReport;

    public ObservableCollection<HostRow> Hosts { get; } = [];

    public MainWindow()
    {
        InitializeComponent();
        ApplyAppearance();
        SizeChanged += (_, _) => UpdateLayoutForWidth();
        SystemParameters.StaticPropertyChanged += OnSystemSettingChanged;
        Closed += (_, _) => SystemParameters.StaticPropertyChanged -= OnSystemSettingChanged;
        _runner.LineReceived += OnRunnerLine;
        _runner.ProgressReceived += OnRunnerProgress;
        BuildToolButtons();
        // Save stays disabled until a finished run leaves a result to export.
        ReportBox.TextChanged += (_, _) => SaveResultButton.IsEnabled = ReportBox.Text.Length > 0;
        // A scope edit invalidates a previously given scan acknowledgement.
        CidrBox.TextChanged += (_, _) => { if (CidrAuth.IsChecked == true) CidrAuth.IsChecked = false; };
    }

    private void Window_Loaded(object sender, RoutedEventArgs e)
    {
        if (_toolButtons.Count > 0) SelectTool(_toolButtons[0].Tag as ToolDefinition ?? ToolCatalog.All[0]);
        var located = CliLocator.Locate();
        CliStatus.Text = located is null
            ? "Command line unavailable. Install or build tbndx alongside NetworkDX."
            : "Command line ready  ·  tbndx";
    }

    private bool _paperMode;

    private void ThemeButton_Click(object sender, RoutedEventArgs e)
    {
        _paperMode = !_paperMode;
        ApplyAppearance();
    }

    private void OnSystemSettingChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(SystemParameters.HighContrast)) ApplyAppearance();
    }

    private void ApplyAppearance()
    {
        var contrast = SystemParameters.HighContrast;
        var name = contrast ? "Contrast" : _paperMode ? "Paper" : "Ink";
        var palette = new Uri($"/Toolbox-NetDx.Workbench;component/Themes/{name}.xaml", UriKind.Relative);
        var dictionaries = Resources.MergedDictionaries;
        var current = dictionaries.First(dictionary => dictionary.Contains("canvas"));
        if (current.Source != palette)
            dictionaries[dictionaries.IndexOf(current)] = new ResourceDictionary { Source = palette };

        // The WPF Fluent theme supplies native control states, popups and focus indicators.
#pragma warning disable WPF0001
        ThemeMode = contrast ? ThemeMode.None : _paperMode ? ThemeMode.Light : ThemeMode.Dark;
#pragma warning restore WPF0001
        ThemeButton.Content = _paperMode ? "Ink mode" : "Paper mode";
        ThemeButton.Visibility = contrast ? Visibility.Collapsed : Visibility.Visible;
    }

    private void UpdateLayoutForWidth()
    {
        var compact = ActualWidth < 860;
        var columns = WorkbenchGrid.ColumnDefinitions;
        columns[0].Width = new GridLength(compact ? 1 : 2, GridUnitType.Star);
        columns[0].MaxWidth = compact ? double.PositiveInfinity : 520;
        columns[1].Width = new GridLength(compact ? 0 : 14);
        columns[2].Width = compact ? new GridLength(0) : new GridLength(3, GridUnitType.Star);
        Grid.SetRow(OutputPanels, compact ? 1 : 0);
        Grid.SetColumn(OutputPanels, compact ? 0 : 2);
        OutputPanels.Margin = new Thickness(0, compact ? 12 : 0, 0, 0);
        OutputPanels.Height = compact ? 440 : double.NaN;
        WorkbenchScroll.VerticalScrollBarVisibility = compact ? ScrollBarVisibility.Auto : ScrollBarVisibility.Disabled;
    }

    private void OptionsChanged(object sender, RoutedEventArgs e) => UpdatePreview();

    private void BuildToolButtons()
    {
        foreach (var tool in ToolCatalog.All)
        {
            var button = new Button
            {
                Content = tool.Title,
                Tag = tool,
                ToolTip = tool.Summary
            };
            button.SetResourceReference(Control.StyleProperty, "ToolButton");
            System.Windows.Automation.AutomationProperties.SetName(button, tool.Title);
            button.Click += ToolButton_Click;
            _toolButtons.Add(button);
            CommandButtons.Children.Add(button);
        }
    }

    private void ToolButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: ToolDefinition tool }) SelectTool(tool);
    }

    private void SelectTool(ToolDefinition tool)
    {
        foreach (var button in _toolButtons)
        {
            var selected = ReferenceEquals(button.Tag, tool);
            button.SetResourceReference(Control.StyleProperty, selected ? "ToolButtonSelected" : "ToolButton");
        }
        ApplyTool(tool);
    }

    private void ApplyTool(ToolDefinition tool)
    {
        _tool = tool;
        _textFields.Clear();
        _comboFields.Clear();
        _toggleFields.Clear();
        FieldsPanel.Children.Clear();

        foreach (var parameter in tool.Parameters)
        {
            FieldsPanel.Children.Add(BuildField(parameter));
            FieldsPanel.Children.Add(new Border { Height = 10 });
        }

        AuthCheck.Visibility = tool.RequiresAuthorization ? Visibility.Visible : Visibility.Collapsed;
        AuthCheck.IsChecked = false;
        ToolSummary.Text = tool.Summary;
        UpdatePreview();
    }

    private FrameworkElement BuildField(ToolParameter parameter)
    {
        var stack = new StackPanel();
        var label = new TextBlock
        {
            Text = parameter.Label + (parameter.Required ? " *" : string.Empty),
            FontWeight = FontWeights.SemiBold,
            Margin = new Thickness(0, 0, 0, 4)
        };
        label.SetResourceReference(TextBlock.ForegroundProperty, "text");
        label.SetResourceReference(TextBlock.StyleProperty, "FieldLabel");
        stack.Children.Add(label);

        if (parameter.Kind == FieldKind.Toggle)
        {
            var toggle = new CheckBox { Content = "Enabled", Margin = new Thickness(0, 0, 0, 4) };
            _toggleFields[parameter.Name] = toggle;
            stack.Children.Add(toggle);
        }
        else if (parameter.Kind == FieldKind.Choice && parameter.Choices is not null)
        {
            var combo = new ComboBox { MinHeight = 38, ItemsSource = parameter.Choices };
            System.Windows.Automation.AutomationProperties.SetName(combo, parameter.Label);
            if (!string.IsNullOrWhiteSpace(parameter.DefaultValue) && parameter.Choices.Contains(parameter.DefaultValue))
                combo.SelectedItem = parameter.DefaultValue;
            else if (parameter.Choices.Count > 0)
                combo.SelectedIndex = 0;
            combo.SelectionChanged += (_, _) => UpdatePreview();
            _comboFields[parameter.Name] = combo;
            stack.Children.Add(combo);
        }
        else
        {
            var box = new TextBox { MinHeight = 38, Text = parameter.DefaultValue ?? string.Empty };
            box.SetResourceReference(Control.StyleProperty, "FieldBox");
            System.Windows.Automation.AutomationProperties.SetName(box, parameter.Label);
            box.TextChanged += (_, _) => UpdatePreview();
            if (_tool is { RequiresAuthorization: true } && parameter.Name == "scope")
                box.TextChanged += (_, _) => { if (AuthCheck.IsChecked == true) AuthCheck.IsChecked = false; };
            _textFields[parameter.Name] = box;
            stack.Children.Add(box);
        }

        if (!string.IsNullOrWhiteSpace(parameter.Help))
        {
            var help = new TextBlock
            {
                Text = parameter.Help,
                TextWrapping = TextWrapping.Wrap,
                FontSize = 13,
                Margin = new Thickness(0, 4, 0, 0)
            };
            help.SetResourceReference(TextBlock.ForegroundProperty, "muted");
            help.SetResourceReference(TextBlock.StyleProperty, "FieldHelp");
            stack.Children.Add(help);
        }
        return stack;
    }

    private WorkbenchFieldValues CollectFieldValues()
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, box) in _textFields) values[name] = box.Text;
        foreach (var (name, combo) in _comboFields) values[name] = combo.SelectedItem?.ToString() ?? string.Empty;
        var toggles = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, toggle) in _toggleFields) toggles[name] = toggle.IsChecked == true;
        return new WorkbenchFieldValues(values, toggles);
    }

    private IReadOnlyList<string> BuildArguments(ToolDefinition tool, bool includeJson)
        => ArgumentBuilder.Build(tool, CollectFieldValues(), includeJson, AuthCheck.IsChecked == true);

    private void UpdatePreview()
    {
        if (_tool is null) return;
        var arguments = BuildArguments(_tool, JsonCheck.IsChecked == true);
        CommandPreview.Text = "tbndx " + string.Join(' ', arguments);
    }

    private async void RunButton_Click(object sender, RoutedEventArgs e)
    {
        if (_tool is null || _running) return;
        var arguments = BuildArguments(_tool, JsonCheck.IsChecked == true);
        if (_tool.RequiresAuthorization && AuthCheck.IsChecked != true)
        {
            AppendLine("out: Authorization is required for this tool. Tick the authorization box first.");
            ExitStatus.Text = "Not started";
            return;
        }
        if (!ValidateRequired(_tool, out var missing))
        {
            AppendLine("out: Missing required value: " + missing);
            ExitStatus.Text = "Not started";
            return;
        }
        await ExecuteAsync(arguments, OutputBox, ReportBox, "Command finished with exit code {0}.");
    }

    private bool ValidateRequired(ToolDefinition tool, out string missing)
    {
        foreach (var parameter in tool.Parameters)
        {
            if (!parameter.Required || parameter.Kind == FieldKind.Toggle) continue;
            if (parameter.Kind == FieldKind.Choice)
            {
                if (!_comboFields.TryGetValue(parameter.Name, out var combo) || combo.SelectedItem is null)
                {
                    missing = parameter.Label;
                    return false;
                }
                continue;
            }
            if (!_textFields.TryGetValue(parameter.Name, out var box) || string.IsNullOrWhiteSpace(box.Text))
            {
                missing = parameter.Label;
                return false;
            }
        }
        missing = string.Empty;
        return true;
    }

    private async void QuickButton_Click(object sender, RoutedEventArgs e)
    {
        if (_running) return;
        var scope = CidrBox.Text.Trim();
        if (!IsCanonicalCidr(scope))
        {
            AppendLine(CidrOutput, "out: Enter a canonical IPv4 CIDR such as 192.168.0.0/16.");
            return;
        }
        if (CidrAuth.IsChecked != true)
        {
            AppendLine(CidrOutput, "out: Confirm the authorization box before scanning.");
            return;
        }
        Hosts.Clear();
        var arguments = new List<string> { "report", "--scope", scope, "--template", "default", "--budget-profile", "quick", "--ack-authorized", "--json" };
        AppendScanFileOptions(arguments);
        await ExecuteAsync(arguments, CidrOutput, CidrReport, "Quick discovery finished with exit code {0}.");
    }

    private async void CompleteButton_Click(object sender, RoutedEventArgs e)
    {
        if (_running) return;
        var scope = CidrBox.Text.Trim();
        if (!IsCanonicalCidr(scope))
        {
            AppendLine(CidrOutput, "out: Enter a canonical IPv4 CIDR such as 192.168.0.0/16.");
            return;
        }
        if (CidrAuth.IsChecked != true)
        {
            AppendLine(CidrOutput, "out: Confirm the authorization box before scanning.");
            return;
        }
        var selected = HostList.SelectedItems.Cast<HostRow>().Select(row => row.IpAddress).ToArray();
        if (selected.Length == 0)
        {
            AppendLine(CidrOutput, "out: Select at least one discovered host for the complete stage.");
            return;
        }
        var arguments = new List<string>
        {
            "report", "--scope", scope, "--template", "default", "--budget-profile", "extended",
            "--full-port-scan", "--hosts", string.Join(',', selected), "--ack-authorized", "--json"
        };
        AppendScanFileOptions(arguments);
        await ExecuteAsync(arguments, CidrOutput, CidrReport, "Complete discovery finished with exit code {0}.");
    }

    private async Task ExecuteAsync(IReadOnlyList<string> arguments, TextBox terminal, TextBox report,
        string completionTemplate)
    {
        // Every attempt owns its own output: the report is cleared first so a failed or
        // canceled run can never leave the previous run's result behind for export.
        var runId = ++_runSequence;
        _activeTerminal = terminal;
        _activeReport = report;
        report.Clear();
        report.Tag = null;
        var located = CliLocator.Locate();
        if (located is null)
        {
            AppendLine(terminal, "out: tbndx command line was not found. Build src\\NetDx.Cli first.");
            ExitStatus.Text = "Unavailable";
            return;
        }

        _running = true;
        SetBusy(true);
        if (ReferenceEquals(report, ReportBox))
        {
            DoctorSummary.Visibility = Visibility.Collapsed;
            ReportBox.Visibility = Visibility.Visible;
        }
        _cancellation = new CancellationTokenSource();
        AppendLine(terminal, "out: $ tbndx " + string.Join(' ', arguments));

        CliRunResult result;
        try
        {
            result = await _runner.RunAsync(located.Value.FileName, located.Value.PrefixArguments, arguments,
                _cancellation.Token).ConfigureAwait(true);
        }
        catch (Exception ex)
        {
            AppendLine(terminal, "err: " + ex.Message);
            ExitStatus.Text = "Failed";
            _running = false;
            SetBusy(false);
            _cancellation.Dispose();
            _cancellation = null;
            return;
        }

        var canceled = _cancellation.IsCancellationRequested;
        ExitStatus.Text = canceled ? "Canceled" : string.Format(CultureInfo.InvariantCulture, completionTemplate, result.ExitCode);
        var payload = string.IsNullOrWhiteSpace(result.StandardOutput) ? result.StandardError : result.StandardOutput;
        if (payload.Length > 0)
        {
            report.Text = payload;
            report.Tag = runId;
            if (ReferenceEquals(report, CidrReport)) PopulateHosts(payload);
            else if (!canceled && result.ExitCode == 0 && arguments[0] == "doctor" && arguments.Contains("--json"))
                ShowDoctorSummary(payload);
        }
        _running = false;
        SetBusy(false);
        _cancellation.Dispose();
        _cancellation = null;
    }

    private void AppendScanFileOptions(List<string> arguments)
    {
        var checkpoint = CheckpointBox.Text.Trim();
        if (checkpoint.Length > 0) { arguments.Add("--checkpoint"); arguments.Add(checkpoint); }
        var resume = ResumeBox.Text.Trim();
        if (resume.Length > 0) { arguments.Add("--resume"); arguments.Add(resume); }
        var csv = CsvBox.Text.Trim();
        if (csv.Length > 0) { arguments.Add("--csv"); arguments.Add(csv); }
    }

    private void ShowDoctorSummary(string payload)
    {
        // An older or unexpected payload stays readable and exportable as raw output.
        try
        {
            using var document = JsonDocument.Parse(payload);
            var environment = document.RootElement.GetProperty("result").GetProperty("environment");
            var fields = new[] { ("Operating system", "os"), ("OS architecture", "osArchitecture"),
                ("Process architecture", "processArchitecture"), ("Runtime", "framework") };
            var rows = fields.Select(field => KeyValuePair.Create(field.Item1, environment.GetProperty(field.Item2).GetString())).ToArray();
            if (rows.Any(row => string.IsNullOrWhiteSpace(row.Value))) return;
            DoctorFacts.ItemsSource = rows;
            ReportBox.Visibility = Visibility.Collapsed;
            DoctorSummary.Visibility = Visibility.Visible;
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException) { }
    }

    private void PopulateHosts(string payload)
    {
        foreach (var host in ScanReportParser.ParseHosts(payload))
        {
            var existing = Hosts.FirstOrDefault(row => row.IpAddress == host.IpAddress);
            if (existing is null) Hosts.Add(new HostRow(host));
            else existing.Update(host);
        }
    }

    private void OnRunnerLine(string line)
    {
        Dispatcher.Invoke(() =>
        {
            var target = _activeTerminal ?? (Tabs.SelectedIndex == 1 ? CidrOutput : OutputBox);
            AppendLine(target, line);
        });
    }

    private void OnRunnerProgress(ScanProgressEvent progress)
    {
        Dispatcher.Invoke(() =>
        {
            if (progress.HostIpAddress is null) return;
            var row = Hosts.FirstOrDefault(item => item.IpAddress == progress.HostIpAddress);
            if (row is null)
            {
                row = new HostRow(new DiscoveredHost(progress.HostIpAddress, progress.HostName,
                    progress.OpenPorts, progress.DeviceType, null));
                Hosts.Add(row);
            }
            if (progress.OpenPorts.Count > 0) row.MarkScanned(progress.OpenPorts, progress.DeviceType);
            if (progress.Services.Count > 0)
                row.MarkServices(progress.Services.Select(service =>
                    service.Port + "/" + service.Service + (string.IsNullOrWhiteSpace(service.Version) ? string.Empty : ":" + service.Version)).ToArray());
            row.MarkPortProgress(progress.ScannedPorts, progress.TotalPorts);

            var total = Math.Max(progress.TotalTargets, 1);
            var hostsDone = Math.Clamp(progress.CompletedTargets * 100.0 / total, 0, 100);
            var portsTotal = Math.Max(progress.TotalPorts, 1);
            var portsDone = Math.Clamp(progress.ScannedPorts * 100.0 / portsTotal, 0, 100);
            ScanProgress.Value = progress.TotalPorts > 0 ? portsDone : hostsDone;
            ScanStatus.Text = progress.TotalPorts > 0
                ? string.Format(CultureInfo.InvariantCulture,
                    "{0}: {1:N0}/{2:N0} ports · {3} open · {4:N0} attempts", progress.Stage,
                    progress.ScannedPorts, progress.TotalPorts, progress.OpenPorts.Count, progress.Attempts)
                : string.Format(CultureInfo.InvariantCulture,
                    "{0}: {1}/{2} targets · {3:N0} attempts", progress.Stage, progress.CompletedTargets,
                    progress.TotalTargets, progress.Attempts);
        });
    }

    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        if (_cancellation is null) return;
        _cancellation.Cancel();
        AppendLine(Tabs.SelectedIndex == 1 ? CidrOutput : OutputBox, "out: Cancellation requested.");
    }

    private void SaveButton_Click(object sender, RoutedEventArgs e)
    {
        var source = Tabs.SelectedIndex == 1 ? CidrReport : ReportBox;
        if (source.Tag is not int)
        {
            MessageBox.Show(this, "This result does not belong to a finished run. Run the command again to export it.",
                "Toolbox-NetDx", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var content = source.Text;
        if (string.IsNullOrWhiteSpace(content))
        {
            MessageBox.Show(this, "There is no result to export yet.", "Toolbox-NetDx",
                MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        // The suggested extension follows the finished run's output, not a fixed default.
        var trimmed = content.TrimStart();
        var isJson = trimmed.StartsWith('{');
        var isMarkdown = !isJson && trimmed.StartsWith('#');
        var extension = isJson ? ".json" : isMarkdown ? ".md" : ".txt";
        var baseName = Tabs.SelectedIndex == 1 ? "network-scan-report" : "network-result";
        var dialog = new SaveFileDialog
        {
            Title = "Export Toolbox-NetDx result",
            Filter = isJson
                ? "JSON (*.json)|*.json|Text file (*.txt)|*.txt|Markdown (*.md)|*.md|All files (*.*)|*.*"
                : isMarkdown
                    ? "Markdown (*.md)|*.md|Text file (*.txt)|*.txt|JSON (*.json)|*.json|All files (*.*)|*.*"
                    : "Text file (*.txt)|*.txt|Markdown (*.md)|*.md|JSON (*.json)|*.json|All files (*.*)|*.*",
            FileName = baseName + extension,
            DefaultExt = extension
        };
        if (dialog.ShowDialog(this) != true) return;
        File.WriteAllText(dialog.FileName, content);
        AppendLine(Tabs.SelectedIndex == 1 ? CidrOutput : OutputBox, "out: Exported to " + dialog.FileName);
    }

    private void SetBusy(bool busy)
    {
        RunButton.IsEnabled = !busy;
        QuickButton.IsEnabled = !busy;
        CompleteButton.IsEnabled = !busy;
        CancelButton.IsEnabled = busy;
        // The tool picker stays usable while a scan runs in the background so the operator
        // can inspect other results; only starting another action is blocked.
        BackgroundNotice.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
    }

    private static void AppendLine(TextBox box, string line)
    {
        box.AppendText(line + Environment.NewLine);
        box.ScrollToEnd();
    }

    private void AppendLine(string line) => AppendLine(Tabs.SelectedIndex == 1 ? CidrOutput : OutputBox, line);

    private static bool IsCanonicalCidr(string value)
    {
        var parts = value.Split('/', 2);
        if (parts.Length != 2) return false;
        if (!System.Net.IPAddress.TryParse(parts[0], out var address)) return false;
        if (address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return false;
        if (!int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var prefix)) return false;
        if (prefix is < 0 or > 32) return false;
        var bytes = address.GetAddressBytes();
        var numeric = ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
        var mask = prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);
        return (numeric & mask) == numeric;
    }
}

public sealed class HostRow : INotifyPropertyChanged
{
    public HostRow(DiscoveredHost host)
    {
        IpAddress = host.IpAddress;
        HostName = host.HostName;
        OpenPorts = host.OpenPorts;
        DeviceType = host.DeviceType;
        SnmpStatus = host.SnmpStatus;
        Status = "Discovered";
        Display = BuildDisplay();
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    public string IpAddress { get; }
    public string? HostName { get; private set; }
    public IReadOnlyList<int> OpenPorts { get; private set; }
    public string? DeviceType { get; private set; }
    public string? SnmpStatus { get; private set; }
    public string Status { get; private set; }
    public string Services { get; private set; } = string.Empty;
    public int PortsScanned { get; private set; }
    public int PortsTotal { get; private set; }
    public string Display { get; private set; }

    public void Update(DiscoveredHost host)
    {
        HostName = host.HostName;
        OpenPorts = host.OpenPorts;
        DeviceType = host.DeviceType;
        SnmpStatus = host.SnmpStatus;
        Refresh();
    }

    public void MarkScanned(IReadOnlyList<int> ports, string? deviceType)
    {
        if (ports.Count > 0) OpenPorts = ports;
        if (!string.IsNullOrWhiteSpace(deviceType)) DeviceType = deviceType;
        Status = "Scanned";
        Refresh();
    }

    public void MarkServices(IReadOnlyList<string> services)
    {
        Services = services.Count == 0 ? string.Empty : string.Join(';', services);
        Refresh();
    }

    public void MarkPortProgress(int scanned, int total)
    {
        if (total <= 0) return;
        PortsScanned = scanned;
        PortsTotal = total;
        Refresh();
    }

    private void Refresh()
    {
        Display = BuildDisplay();
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Display)));
    }

    private string BuildDisplay()
        => string.Format(CultureInfo.InvariantCulture, "{0}  {1}  [{2}]  {3}{4}{5}", IpAddress,
            string.IsNullOrWhiteSpace(HostName) ? "no-hostname" : HostName,
            OpenPorts.Count == 0 ? "no-open-ports" : string.Join(',', OpenPorts),
            Services.Length == 0 ? string.Empty : "  " + Services,
            PortsTotal > 0 ? string.Format(CultureInfo.InvariantCulture, "  ports {0:N0}/{1:N0}", PortsScanned, PortsTotal) : string.Empty,
            Status);
}
