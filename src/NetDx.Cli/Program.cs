using System.Globalization;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using NetDx.Core.Capabilities;
using NetDx.Core.Compare;
using NetDx.Core.Dns;
using NetDx.Core.Format;
using NetDx.Core.Model;
using NetDx.Core.Network;
using NetDx.Core.Probe;
using NetDx.Core.Proxy;
using NetDx.Core.Redaction;
using NetDx.Core.Sanitize;
using NetDx.Discovery;

namespace NetDx.Cli;

internal static partial class Program
{
    private static readonly JsonSerializerOptions JsonOptions = NetDxJson.CreateOptions();

    private static async Task<int> Main(string[] args)
    {
        try
        {
            var options = CliArguments.Parse(args);
            if (options.ShowHelp)
            {
                PrintUsage();
                return ExitCodes.Ok;
            }
            if (options.ShowVersion)
            {
                Console.Out.WriteLine($"{ToolIdentity.Name} {ToolIdentity.Version}");
                return ExitCodes.Ok;
            }

            return options.Command switch
            {
                "doctor" => RunDoctor(options),
                "dns" => await RunDnsAsync(options).ConfigureAwait(false),
                "adapters" => RunAdapters(options),
                "route" => await RunRouteAsync(options).ConfigureAwait(false),
                "http" => await RunHttpAsync(options).ConfigureAwait(false),
                "tls" => await RunTlsAsync(options).ConfigureAwait(false),
                "diagnose" => await RunDiagnoseAsync(options).ConfigureAwait(false),
                "report" => await RunReportAsync(options).ConfigureAwait(false),
                "templates" => RunTemplates(options),
                "inventory" => await RunInventoryAsync(options).ConfigureAwait(false),
                "probe" => await RunProbeAsync(options).ConfigureAwait(false),
                "check" => await RunCheckAsync(options).ConfigureAwait(false),
                "compare" => RunCompare(options),
                "sanitize" => RunSanitize(options),
                "proxy" => RunProxy(options),
                "help" => PrintUsage(),
                null => PrintUsage(),
                _ => PrintUsage(options.Command)
            };
        }
        catch (ArgumentException ex)
        {
            Console.Error.WriteLine($"{ToolIdentity.Name}: {ex.Message}");
            return ExitCodes.UsageError;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"{ToolIdentity.Name}: {ex.Message}");
            return ExitCodes.InternalError;
        }
    }

    private static int RunCompare(CliArguments options)
    {
        if (options.Positionals.Count != 2)
            throw new ArgumentException("Usage: tbndx compare <baseline-envelope.json> <current-envelope.json> [--json]");
        var report = new ReportCompareService().Compare(options.Positionals[0], options.Positionals[1]);
        if (options.Json)
            WriteJson(CreateEnvelope("compare", report, report.Verdict, report.Findings, report.TimestampUtc, report.Duration));
        else
        {
            foreach (var line in ComparePresentation.HeaderLines(report)) Console.Out.WriteLine(line);
            Console.Out.WriteLine();
            foreach (var line in ComparePresentation.DifferenceLines(report)) Console.Out.WriteLine(line);
        }
        return report.Verdict switch
        {
            Verdict.Ok => ExitCodes.Ok,
            Verdict.Warning or Verdict.Failed => ExitCodes.DiagnosticFailure,
            _ => ExitCodes.Inconclusive
        };
    }

    private static int RunSanitize(CliArguments options)
    {
        if (options.Positionals.Count != 1)
            throw new ArgumentException("Usage: tbndx sanitize <envelope.json> [--out <redacted.json>] [--json]");
        var report = new SanitizeService().Sanitize(options.Positionals[0], options.GetValue("out"));
        if (options.Json)
        {
            WriteJson(CreateEnvelope("sanitize", report, report.Verdict, report.Findings, report.TimestampUtc, report.Duration));
        }
        else
        {
            foreach (var line in SanitizePresentation.PreviewLines(report)) Console.Out.WriteLine(line);
        }

        return report.Verdict == Verdict.Ok ? ExitCodes.Ok : ExitCodes.DiagnosticFailure;
    }

    private static int RunProxy(CliArguments options)
    {
        if (options.Positionals.Count != 0)
            throw new ArgumentException("Usage: tbndx proxy [--json]");
        var started = DateTimeOffset.UtcNow;
        var report = new ProxyInspectorService().Inspect();
        if (options.Json)
        {
            WriteJson(CreateEnvelope("proxy", report, report.Verdict, report.Findings, started,
                DateTimeOffset.UtcNow - started));
        }
        else
        {
            foreach (var line in ProxyPresentation.EffectiveLines(report)) Console.Out.WriteLine(line);
        }

        return ExitCodes.Ok;
    }

    private static int RunDoctor(CliArguments options)
    {
        var started = DateTimeOffset.UtcNow;
        var report = CollectDoctorReport(started);

        var envelope = CreateEnvelope("doctor", report, report.Verdict, report.Findings, started, report.Duration);
        if (options.Json)
        {
            WriteJson(envelope);
        }
        else
        {
            Console.Out.WriteLine($"{ToolIdentity.Name} doctor");
            Console.Out.WriteLine($"OS: {report.Environment.Os} ({report.Environment.OsArchitecture})");
            Console.Out.WriteLine($"Runtime: {report.Environment.Framework}");
            Console.Out.WriteLine("Components:");
            foreach (var line in EnvironmentPresentation.ComponentLines(report.Drivers))
                Console.Out.WriteLine($"  {line}");
        }
        return ExitCodes.Ok;
    }

    private static DoctorReport CollectDoctorReport(DateTimeOffset started)
    {
        var drivers = DetectDrivers();
        return new DoctorReport
        {
            Kind = "doctor", Target = "localhost", Verdict = Verdict.Ok, TimestampUtc = started,
            Duration = DateTimeOffset.UtcNow - started, Summary = "Environment inspection completed.",
            Findings = [], Data = new Dictionary<string, object?> { ["driverCount"] = drivers.Count },
            Environment = new DoctorEnvironment
            {
                Os = Environment.OSVersion.VersionString,
                OsArchitecture = RuntimeInformation.OSArchitecture.ToString(),
                ProcessArchitecture = RuntimeInformation.ProcessArchitecture.ToString(),
                Framework = RuntimeInformation.FrameworkDescription
            },
            Drivers = drivers
        };
    }

    private static async Task<int> RunDnsAsync(CliArguments options)
    {
        if (options.Positionals.Count != 1)
            throw new ArgumentException("Usage: tbndx dns <name> [--type A|AAAA|CNAME|MX|TXT|NS|SOA|PTR|SRV|CAA] [--server <ip>] [--timeout-ms <n>]");

        var name = options.Positionals[0];
        var typeText = options.GetValue("type") ?? "A";
        if (!Enum.TryParse<DnsRecordType>(typeText, ignoreCase: true, out var type)
            || type == DnsRecordType.Unknown || !Enum.IsDefined(type))
            throw new ArgumentException($"Unsupported DNS record type '{typeText}'.");

        IPAddress? resolver = null;
        var serverText = options.GetValue("server");
        if (serverText is not null && !IPAddress.TryParse(serverText, out resolver))
            throw new ArgumentException($"Resolver '{serverText}' is not an IP address.");

        var timeoutMs = 3000;
        var timeoutText = options.GetValue("timeout-ms");
        if (timeoutText is not null && (!int.TryParse(timeoutText, NumberStyles.None, CultureInfo.InvariantCulture, out timeoutMs)
                                        || timeoutMs is < 100 or > 60000))
            throw new ArgumentException("--timeout-ms must be an integer from 100 through 60000.");

        var started = DateTimeOffset.UtcNow;
        DnsQueryReport result;
        try
        {
            result = await new DnsQueryClient().QueryAsync(name, type, resolver, TimeSpan.FromMilliseconds(timeoutMs))
                .ConfigureAwait(false);
        }
        catch (TimeoutException ex)
        {
            var elapsed = DateTimeOffset.UtcNow - started;
            var finding = new DiagnosticFinding
            {
                Code = "DNS_TIMEOUT",
                Severity = Severity.Error,
                Message = ex.Message,
                Remedy = "Check resolver reachability and VPN/split-DNS settings.",
                Evidence = new Dictionary<string, object?> { ["target"] = name, ["timeoutMs"] = timeoutMs }
            };
            var timeoutResult = new DnsQueryFailure
            {
                Kind = "dns",
                Target = name,
                Verdict = Verdict.Inconclusive,
                TimestampUtc = started,
                Duration = elapsed,
                Summary = ex.Message,
                Findings = [finding],
                Data = new Dictionary<string, object?> { ["queryType"] = type.ToString(), ["resolver"] = resolver?.ToString() ?? "system" }
            };
            if (options.Json)
                WriteJson(CreateEnvelope("dns", timeoutResult, timeoutResult.Verdict, timeoutResult.Findings, started, elapsed));
            else
                WriteDnsFailure(timeoutResult);
            return ExitCodes.Inconclusive;
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.Net.Sockets.SocketException
                                   or DnsFormatException or System.Text.Json.JsonException
                                   or System.ComponentModel.Win32Exception or PlatformNotSupportedException)
        {
            var elapsed = DateTimeOffset.UtcNow - started;
            var finding = new DiagnosticFinding
            {
                Code = "DNS_QUERY_FAILED",
                Severity = Severity.Warning,
                Message = ex.Message,
                Remedy = "Check the Windows DNS Client, NRPT/split-DNS rules, or select a resolver explicitly with --server.",
                Evidence = new Dictionary<string, object?> { ["target"] = name, ["resolver"] = resolver?.ToString() ?? "windows-system" }
            };
            var failure = new DnsQueryFailure
            {
                Kind = "dns", Target = name, Verdict = Verdict.Inconclusive, TimestampUtc = started,
                Duration = elapsed, Summary = $"DNS query for {name} could not be completed.",
                Findings = [finding], Data = new Dictionary<string, object?> { ["queryType"] = type.ToString() }
            };
            if (options.Json)
                WriteJson(CreateEnvelope("dns", failure, failure.Verdict, failure.Findings, started, elapsed));
            else
                WriteDnsFailure(failure);
            return ExitCodes.Inconclusive;
        }

        if (options.Json)
            WriteJson(CreateEnvelope("dns", result, result.Verdict, result.Findings, started, result.Duration));
        else
            WriteDnsText(result);
        return result.Verdict switch
        {
            Verdict.Ok or Verdict.Warning => ExitCodes.Ok,
            Verdict.Failed => ExitCodes.DiagnosticFailure,
            _ => ExitCodes.Inconclusive
        };
    }

    private static void WriteDnsText(DnsQueryReport report)
    {
        var redactor = new Redactor();
        Console.Out.WriteLine(report.Summary);
        Console.Out.WriteLine($"Resolver: {report.Resolver}");
        foreach (var answer in report.AnswerRecords)
            Console.Out.WriteLine($"{answer.Name,-36} {answer.Ttl,7} {answer.Type,-8} {FormatDnsValue(answer, redactor)}");
        if (report.CnameChain.Count > 0)
            Console.Out.WriteLine("CNAME chain: " + string.Join(" -> ", report.CnameChain.Select(redactor.RedactText)));
        foreach (var record in report.AuthorityRecords)
            Console.Out.WriteLine($"Authority: {record.Name} {record.Type} TTL={record.Ttl} {FormatDnsValue(record, redactor)}");
        foreach (var finding in report.Findings)
            Console.Out.WriteLine($"{finding.Severity}: {redactor.RedactText(finding.Message)}");
    }

    private static string FormatDnsValue(DnsAnswerView answer, Redactor redactor)
    {
        if (answer.Decoded.Count == 0) return "(unparsed RDATA)";
        return string.Join(" ", answer.Decoded.Select(pair =>
        {
            var value = pair.Value is null ? "null" : JsonSerializer.Serialize(pair.Value, JsonOptions);
            return $"{pair.Key}={redactor.RedactText(value)}";
        }));
    }

    private static void WriteDnsFailure(DnsQueryFailure failure)
    {
        var redactor = new Redactor();
        Console.Out.WriteLine($"DNS UNKNOWN - {redactor.RedactText(failure.Target)}: {redactor.RedactText(failure.Summary ?? "query failed")}");
        foreach (var finding in failure.Findings)
        {
            Console.Out.WriteLine($"  {finding.Code}: {redactor.RedactText(finding.Message)}");
            if (!string.IsNullOrWhiteSpace(finding.Remedy)) Console.Out.WriteLine($"  Remedy: {redactor.RedactText(finding.Remedy)}");
        }
    }

    private static int RunAdapters(CliArguments options)
    {
        if (options.Positionals.Count != 0) throw new ArgumentException("Usage: tbndx adapters [--json]");
        var started = DateTimeOffset.UtcNow;
        var adapters = new WindowsNetworkInventory().GetAdapters();
        var elapsed = DateTimeOffset.UtcNow - started;
        var report = new AdapterMapReport
        {
            Kind = "adapters", Target = "localhost", Verdict = Verdict.Ok,
            TimestampUtc = started, Duration = elapsed,
            Summary = $"{adapters.Count} network adapter(s) discovered.", Findings = [],
            Data = new Dictionary<string, object?>(), Adapters = adapters
        };
        if (options.Json)
            WriteJson(CreateEnvelope("adapters", report, report.Verdict, report.Findings, started, elapsed));
        else
            WriteAdaptersText(adapters, report.Summary);
        return ExitCodes.Ok;
    }

    private static async Task<int> RunRouteAsync(CliArguments options)
    {
        if (options.Positionals.Count != 2 || !options.Positionals[0].Equals("get", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Usage: tbndx route get <ipv4-or-ipv6-address> [--json]");
        var target = options.Positionals[1];
        var started = DateTimeOffset.UtcNow;
        try
        {
            var route = await new WindowsNetworkInventory().FindRouteAsync(target).ConfigureAwait(false);
            var elapsed = DateTimeOffset.UtcNow - started;
            var report = new RouteLookupReport
            {
                Kind = "route", Target = target, Verdict = Verdict.Ok, TimestampUtc = started,
                Duration = elapsed, Summary = $"Windows route to {target} uses {route.InterfaceAlias} via {route.NextHop}.",
                Findings = [], Data = new Dictionary<string, object?>(), Route = route
            };
            if (options.Json)
                WriteJson(CreateEnvelope("route", report, report.Verdict, report.Findings, started, elapsed));
            else
                WriteRouteText(route);
            return ExitCodes.Ok;
        }
        catch (Exception ex) when (ex is PlatformNotSupportedException or InvalidOperationException or TimeoutException or System.ComponentModel.Win32Exception or System.Text.Json.JsonException)
        {
            var elapsed = DateTimeOffset.UtcNow - started;
            var finding = new DiagnosticFinding
            {
                Code = "ROUTE_LOOKUP_FAILED", Severity = Severity.Warning,
                Message = ex.Message,
                Remedy = "Check that the destination is a literal IP and that the Windows NetTCPIP module is available.",
                Evidence = new Dictionary<string, object?> { ["destination"] = target }
            };
            var report = new RouteLookupFailure
            {
                Kind = "route", Target = target, Verdict = Verdict.Inconclusive, TimestampUtc = started,
                Duration = elapsed, Summary = $"Route lookup for {target} could not be completed.",
                Findings = [finding], Data = new Dictionary<string, object?>()
            };
            if (options.Json)
                WriteJson(CreateEnvelope("route", report, report.Verdict, report.Findings, started, elapsed));
            else
                Console.Out.WriteLine($"Route UNKNOWN - {target}: {new Redactor().RedactText(ex.Message)}");
            return ExitCodes.Inconclusive;
        }
    }

    private static void WriteAdaptersText(IReadOnlyList<NetworkAdapterInfo> adapters, string summary)
    {
        var redactor = new Redactor();
        Console.Out.WriteLine(summary);
        foreach (var adapter in adapters)
        {
            Console.Out.WriteLine($"\n{redactor.RedactText(adapter.Name)} [{adapter.Status}] — {redactor.RedactText(adapter.Description)}");
            Console.Out.WriteLine($"  {redactor.RedactText(EnvironmentPresentation.AdapterNote(adapter))}");
            var speed = adapter.SpeedBitsPerSecond > 0
                ? $"{adapter.SpeedBitsPerSecond / 1_000_000d:0.##} Mb/s"
                : "speed not reported";
            Console.Out.WriteLine($"  MAC: {adapter.MacAddress}; speed: {speed}; MTU v4/v6: {adapter.MtuV4?.ToString() ?? "?"}/{adapter.MtuV6?.ToString() ?? "?"}");
            foreach (var address in adapter.Addresses)
                Console.Out.WriteLine($"  {address.AddressFamily}: {address.Address}/{address.PrefixLength}");
            if (adapter.Gateways.Count > 0) Console.Out.WriteLine($"  Gateway: {string.Join(", ", adapter.Gateways)}");
            if (adapter.DnsServers.Count > 0) Console.Out.WriteLine($"  DNS: {string.Join(", ", adapter.DnsServers)}");
        }
    }

    private static void WriteRouteText(EffectiveRouteInfo route)
    {
        var redactor = new Redactor();
        Console.Out.WriteLine(redactor.RedactText(EnvironmentPresentation.RouteChoiceLine(route)));
        Console.Out.WriteLine($"  Source: {route.SourceAddress ?? "unknown"}");
        Console.Out.WriteLine($"  Interface: {redactor.RedactText(route.InterfaceAlias ?? "unknown")} (index {route.InterfaceIndex?.ToString() ?? "?"})");
        Console.Out.WriteLine($"  Prefix: {route.DestinationPrefix ?? "unknown"}; next hop: {route.NextHop ?? "on-link"}; metric: {route.RouteMetric?.ToString() ?? "?"}");
    }

    private static async Task<int> RunHttpAsync(CliArguments options)
    {
        if (options.Positionals.Count != 1) throw new ArgumentException("Usage: tbndx http <url> [--method HEAD|GET] [--timeout-ms <n>] [--json]");
        var uri = ParseUri(options.Positionals[0]);
        var method = (options.GetValue("method") ?? "HEAD").ToUpperInvariant();
        if (method is not ("HEAD" or "GET")) throw new ArgumentException("--method must be HEAD or GET.");
        var timeoutMs = ParseInt(options.GetValue("timeout-ms"), 10000, 100, 60000, "timeout-ms");
        var started = DateTimeOffset.UtcNow;
        HttpTimingResult result;
        try
        {
            result = await new HttpTimingService().MeasureAsync(uri, method, TimeSpan.FromMilliseconds(timeoutMs)).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or InvalidOperationException
                                   or System.Net.Sockets.SocketException or System.Security.Authentication.AuthenticationException)
        {
            var elapsed = DateTimeOffset.UtcNow - started;
            var finding = new DiagnosticFinding
            {
                Code = "HTTP_TIMING_FAILED", Severity = Severity.Error, Message = ex.Message,
                Remedy = "Review the DNS, route, proxy, TCP, and TLS diagnostics for this target."
            };
            result = new HttpTimingFailure
            {
                Kind = "http", Target = uri.Host, Verdict = Verdict.Inconclusive, TimestampUtc = started,
                Duration = elapsed, Summary = $"HTTP request to {uri.Host} could not be measured.",
                Findings = [finding], Data = new Dictionary<string, object?>(), Url = uri.GetLeftPart(UriPartial.Path), Method = method,
                DnsMs = elapsed.TotalMilliseconds, ConnectMs = 0, TlsMs = 0, ServerWaitMs = 0, TotalMs = elapsed.TotalMilliseconds
            };
        }

        if (options.Json)
            WriteJson(CreateEnvelope("http", result, result.Verdict, result.Findings, started, result.Duration));
        else
            WriteHttpText(result);
        return result.Verdict switch { Verdict.Ok or Verdict.Warning => ExitCodes.Ok, Verdict.Failed => ExitCodes.DiagnosticFailure, _ => ExitCodes.Inconclusive };
    }

    private static async Task<int> RunTlsAsync(CliArguments options)
    {
        if (options.Positionals.Count != 1) throw new ArgumentException("Usage: tbndx tls <host> [--port <n>] [--sni <name>] [--timeout-ms <n>] [--json]");
        var host = options.Positionals[0];
        var port = ParseInt(options.GetValue("port"), 443, 1, 65535, "port");
        var sni = options.GetValue("sni");
        var timeoutMs = ParseInt(options.GetValue("timeout-ms"), 6000, 100, 30000, "timeout-ms");
        var started = DateTimeOffset.UtcNow;
        TlsInspectionResult result;
        try
        {
            result = await new TlsInspectionService().InspectAsync(host, port, sni, TimeSpan.FromMilliseconds(timeoutMs)).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is InvalidOperationException or TimeoutException or System.Net.Sockets.SocketException
                                   or System.Security.Authentication.AuthenticationException or System.Security.Cryptography.CryptographicException)
        {
            var elapsed = DateTimeOffset.UtcNow - started;
            var finding = new DiagnosticFinding
            {
                Code = "TLS_HANDSHAKE_FAILED", Severity = Severity.Error, Message = ex.Message,
                Remedy = "Check route, port reachability, SNI, and server TLS configuration."
            };
            result = new TlsInspectionFailure
            {
                Kind = "tls", Target = $"{host}:{port}", Verdict = Verdict.Inconclusive, TimestampUtc = started,
                Duration = elapsed, Summary = $"TLS handshake to {host}:{port} could not be inspected.",
                Findings = [finding], Data = new Dictionary<string, object?>(), Host = host, Port = port, Sni = sni ?? host,
                Protocol = "unknown", CipherSuite = "unknown"
            };
        }
        if (options.Json)
            WriteJson(CreateEnvelope("tls", result, result.Verdict, result.Findings, started, result.Duration));
        else
            WriteTlsText(result);
        return result.Verdict switch { Verdict.Ok => ExitCodes.Ok, Verdict.Warning or Verdict.Failed => ExitCodes.DiagnosticFailure, _ => ExitCodes.Inconclusive };
    }

    private static void WriteHttpText(HttpTimingResult result)
    {
        var redactor = new Redactor();
        Console.Out.WriteLine(result.Summary);
        Console.Out.WriteLine($"URL: {redactor.RedactUrl(result.Url)} ({result.Method})");
        Console.Out.WriteLine("Timing phases:");
        foreach (var line in TimingPresentation.HttpPhases(result)) Console.Out.WriteLine("  " + line);
        if (result.StatusCode is not null) Console.Out.WriteLine($"HTTP: {result.StatusCode} {result.ReasonPhrase}; version {result.HttpVersion}; system proxy used: {result.SystemProxyUsed}");
        if (result.ResolvedAddress is not null) Console.Out.WriteLine($"Connected address: {result.ResolvedAddress}");
        if (result.CertificateSubject is not null)
        {
            var validity = result.CertificateNotAfterUtc is null
                ? "validity unknown"
                : $"valid until {TimingPresentation.UtcWithLocal(result.CertificateNotAfterUtc.Value)}";
            Console.Out.WriteLine($"Certificate: {redactor.RedactText(result.CertificateSubject)}; issuer {redactor.RedactText(result.CertificateIssuer ?? "unknown")}; {validity}; chain valid: {result.CertificateValid}");
        }
        if (result.RedirectLocation is not null) Console.Out.WriteLine($"Redirect: {redactor.RedactUrl(result.RedirectLocation)}");
        foreach (var finding in result.Findings) Console.Out.WriteLine($"{finding.Severity}: {redactor.RedactText(finding.Message)}");
    }

    private static void WriteTlsText(TlsInspectionResult result)
    {
        var redactor = new Redactor();
        Console.Out.WriteLine(result.Summary);
        Console.Out.WriteLine($"SNI: {redactor.RedactText(result.Sni)}; protocol: {result.Protocol}; cipher: {result.CipherSuite}; ALPN: {result.Alpn ?? "none"}");
        if (result.CertificateSubject is not null)
            Console.Out.WriteLine($"Certificate subject: {redactor.RedactText(result.CertificateSubject)}");
        if (result.CertificateIssuer is not null)
            Console.Out.WriteLine($"Certificate issuer: {redactor.RedactText(result.CertificateIssuer)}");
        if (result.CertificateNotAfterUtc is not null)
            Console.Out.WriteLine(result.CertificateNotBeforeUtc is null
                ? $"Valid until: {TimingPresentation.UtcWithLocal(result.CertificateNotAfterUtc.Value)}"
                : $"Valid: {TimingPresentation.UtcWithLocal(result.CertificateNotBeforeUtc.Value)} to {TimingPresentation.UtcWithLocal(result.CertificateNotAfterUtc.Value)}");
        Console.Out.WriteLine($"Chain valid: {result.ChainValid}; policy errors: {result.PolicyErrors ?? "none"}; revocation checked: {result.RevocationChecked}");
        foreach (var san in result.SubjectAlternativeNames) Console.Out.WriteLine($"SAN: {redactor.RedactText(san)}");
        foreach (var error in result.ChainErrors) Console.Out.WriteLine($"Chain: {redactor.RedactText(error)}");
        foreach (var finding in result.Findings) Console.Out.WriteLine($"{finding.Severity}: {redactor.RedactText(finding.Message)}");
    }

    private static async Task<int> RunDiagnoseAsync(CliArguments options)
    {
        if (options.Positionals.Count != 1)
            throw new ArgumentException("Usage: tbndx diagnose <http-or-https-url> --scope <exact-host> --ack-authorized [--timeout-ms <n>] [--json]");
        var uri = ParseUri(options.Positionals[0]);
        var scope = options.GetValue("scope") ?? throw new ArgumentException("--scope is required for active diagnosis.");
        if (!scope.Equals(uri.Host, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("For diagnose, --scope must exactly match the URL host. Ranges and pivots are not supported.");
        if (!options.Authorized) throw new ArgumentException("Active diagnosis requires --ack-authorized. Only test systems you are authorized to assess.");
        var timeoutMs = ParseInt(options.GetValue("timeout-ms"), 10000, 100, 60000, "timeout-ms");
        var started = DateTimeOffset.UtcNow;
        AppendAuthorizationAudit("diagnose", scope, uri.AbsoluteUri);
        LayeredDiagnosisReport report;
        try
        {
            report = await new LayeredDiagnosisService().DiagnoseAsync(uri, scope, TimeSpan.FromMilliseconds(timeoutMs)).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is InvalidOperationException or TimeoutException or System.Net.Sockets.SocketException
                                   or System.ComponentModel.Win32Exception or System.Security.Authentication.AuthenticationException
                                   or System.Text.Json.JsonException or HttpRequestException or TaskCanceledException)
        {
            var elapsed = DateTimeOffset.UtcNow - started;
            var failure = new LayeredDiagnosisReport
            {
                Kind = "diagnosis", Target = uri.Host, Verdict = Verdict.Inconclusive, TimestampUtc = started,
                Duration = elapsed, Summary = $"Diagnosis could not complete for {uri.Host}.",
                Findings = [new DiagnosticFinding
                {
                    Code = "DIAGNOSE_FAILED", Severity = Severity.Warning,
                    Message = new Redactor().RedactText(ex.Message),
                    Remedy = "Run individual dns/route/tls/http checks for more detail."
                }],
                Data = new Dictionary<string, object?>(), Url = uri.GetLeftPart(UriPartial.Path), Scope = scope,
                FirstFailingLayer = null, ResolvedAddress = null, Timeline = [], SystemProxyUsed = false
            };
            if (options.Json) WriteJson(CreateEnvelope("diagnose", failure, failure.Verdict, failure.Findings, started, elapsed));
            else WriteDiagnosisText(failure);
            return ExitCodes.Inconclusive;
        }

        if (options.Json)
            WriteJson(CreateEnvelope("diagnose", report, report.Verdict, report.Findings, report.TimestampUtc, report.Duration));
        else
            WriteDiagnosisText(report);
        return report.Verdict switch
        {
            Verdict.Ok => ExitCodes.Ok,
            Verdict.Warning or Verdict.Failed => ExitCodes.DiagnosticFailure,
            _ => ExitCodes.Inconclusive
        };
    }

    private static async Task<int> RunReportAsync(CliArguments options)
    {
        if (options.Positionals.Count == 0) return await RunCidrReportAsync(options).ConfigureAwait(false);
        if (options.Positionals.Count != 1 || options.FullPortScan)
            throw new ArgumentException("Usage: tbndx report <http-or-https-url> --scope <exact-host> --ack-authorized [--timeout-ms <n>] [--out <file.md>] [--json]");

        var uri = ParseUri(options.Positionals[0]);
        var scope = options.GetValue("scope") ?? throw new ArgumentException("--scope is required for a live report.");
        if (!scope.Equals(uri.Host, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("For report, --scope must exactly match the URL host. Ranges and pivots are not supported.");
        if (!options.Authorized)
            throw new ArgumentException("A live report runs active diagnosis checks and requires --ack-authorized. Only assess systems you are authorized to test.");

        var timeoutMs = ParseInt(options.GetValue("timeout-ms"), 10000, 100, 60000, "timeout-ms");
        var outputPath = options.GetValue("out");
        var started = DateTimeOffset.UtcNow;
        AppendAuthorizationAudit("report", scope, uri.AbsoluteUri);

        var doctor = CollectDoctorReport(started);
        var localWebBindings = await new LocalWebBindingInventorySource().CollectAsync().ConfigureAwait(false);
        var reportFindings = new List<DiagnosticFinding>();
        IReadOnlyList<NetworkAdapterInfo> adapters;
        try
        {
            adapters = new WindowsNetworkInventory().GetAdapters();
        }
        catch (Exception ex) when (ex is PlatformNotSupportedException or System.Net.NetworkInformation.NetworkInformationException)
        {
            adapters = [];
            reportFindings.Add(new DiagnosticFinding
            {
                Code = "REPORT_ADAPTERS_UNAVAILABLE", Severity = Severity.Warning,
                Message = new Redactor().RedactText(ex.Message),
                Remedy = "Run the report on a supported Windows host and check network adapter availability."
            });
        }

        LayeredDiagnosisReport diagnosis;
        try
        {
            diagnosis = await new LayeredDiagnosisService()
                .DiagnoseAsync(uri, scope, TimeSpan.FromMilliseconds(timeoutMs)).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is InvalidOperationException or TimeoutException or System.Net.Sockets.SocketException
                                   or System.ComponentModel.Win32Exception or System.Security.Authentication.AuthenticationException
                                   or System.Text.Json.JsonException or HttpRequestException or TaskCanceledException)
        {
            var elapsed = DateTimeOffset.UtcNow - started;
            var finding = new DiagnosticFinding
            {
                Code = "REPORT_DIAGNOSIS_INCOMPLETE", Severity = Severity.Warning,
                Message = new Redactor().RedactText(ex.Message),
                Remedy = "Run the individual dns, route, tls, or http checks for more detail."
            };
            diagnosis = new LayeredDiagnosisReport
            {
                Kind = "diagnosis", Target = uri.Host, Verdict = Verdict.Inconclusive, TimestampUtc = started,
                Duration = elapsed, Summary = $"Layered diagnosis could not complete for {uri.Host}.",
                Findings = [finding], Data = new Dictionary<string, object?>(), Url = uri.GetLeftPart(UriPartial.Path),
                Scope = scope, FirstFailingLayer = null, ResolvedAddress = null, Timeline = [], SystemProxyUsed = false
            };
        }

        reportFindings.AddRange(diagnosis.Findings);
        var duration = DateTimeOffset.UtcNow - started;
        var verdict = diagnosis.Verdict;
        if (reportFindings.Any(finding => finding.Code == "REPORT_ADAPTERS_UNAVAILABLE") && verdict == Verdict.Ok)
            verdict = Verdict.Warning;
        var report = new NetworkReportResult
        {
            Kind = "report", Target = new Redactor().RedactUrl(uri.AbsoluteUri), Verdict = verdict,
            TimestampUtc = started, Duration = duration,
            Summary = $"Network report for {uri.Host}: {diagnosis.Verdict} through layered diagnosis.",
            Findings = reportFindings, Data = new Dictionary<string, object?> { ["adapterCount"] = adapters.Count },
            Environment = doctor.Environment, Components = doctor.Drivers, Adapters = adapters,
            LocalWebBindings = localWebBindings.Bindings, LocalWebBindingWarnings = localWebBindings.Warnings,
            Diagnosis = diagnosis, Scope = scope, AuthorizationAcknowledged = true, AuthorizedBy = Environment.UserName
        };

        var markdown = RenderNetworkReportMarkdown(report);
        if (outputPath is not null) WriteNetworkReportFile(markdown, outputPath);
        if (options.Json)
            WriteJson(CreateEnvelope("report", report, report.Verdict, report.Findings, started, duration));
        else if (outputPath is null)
            Console.Out.Write(markdown);
        else
            Console.Out.WriteLine($"Markdown report written to {Path.GetFullPath(outputPath)}");

        return verdict switch
        {
            Verdict.Ok => ExitCodes.Ok,
            Verdict.Warning or Verdict.Failed => ExitCodes.DiagnosticFailure,
            _ => ExitCodes.Inconclusive
        };
    }

    private static async Task<int> RunCidrReportAsync(CliArguments options)
    {
        if (options.Positionals.Count != 0)
            throw new ArgumentException("CIDR report mode does not take a positional URL. Use --scope <ipv4-cidr>.");
        var scopeText = options.GetValue("scope") ?? throw new ArgumentException("--scope <ipv4-cidr> is required for network inventory.");
        var scope = NetworkRangeScanner.NormalizeScope(scopeText);
        if (!options.Authorized)
            throw new ArgumentException("Network inventory scans require --ack-authorized. Only scan networks you are authorized to assess.");

        var templateName = options.GetValue("template") ?? "default";
        var templates = new NetworkScanTemplateStore();
        var template = templates.Load(templateName);
        var budgetProfile = options.GetValue("budget-profile");
        if (budgetProfile is not null)
        {
            _ = NetworkScanTemplateStore.ResolveBudget(budgetProfile);
            template = template with { BudgetProfile = budgetProfile };
        }

        var hostsText = options.GetValue("hosts");
        var hostsFile = options.GetValue("hosts-file");
        if (hostsText is not null && hostsFile is not null) throw new ArgumentException("Use either --hosts or --hosts-file, not both.");
        if (options.FullPortScan && hostsText is null && hostsFile is null)
            throw new ArgumentException("--full-port-scan requires --hosts <ip1,ip2,...> or --hosts-file <file.txt>.");
        if (!options.FullPortScan && (hostsText is not null || hostsFile is not null))
            throw new ArgumentException("--hosts and --hosts-file may only be used with --full-port-scan.");
        var selectedHosts = options.FullPortScan
            ? hostsFile is not null ? ReadSelectedHostsFile(hostsFile) : hostsText!.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Distinct(StringComparer.OrdinalIgnoreCase).ToArray()
            : Array.Empty<string>();
        if (options.FullPortScan && selectedHosts.Length == 0)
            throw new ArgumentException("The selected host list must contain at least one literal IP address.");

        var outputPath = options.GetValue("out");
        var started = DateTimeOffset.UtcNow;
        var localAdapters = new WindowsNetworkInventory().GetAdapters();
        AppendAuthorizationAudit("report", scope, options.FullPortScan ? string.Join(',', selectedHosts) : scope);

        var localWebBindings = await new LocalWebBindingInventorySource().CollectAsync().ConfigureAwait(false);
        var scanner = new NetworkRangeScanner();
        var progress = new Progress<NetworkScanProgress>(WriteScanProgress);
        var scanOptions = new NetworkScanOptions
        {
            CheckpointPath = options.GetValue("checkpoint"),
            ResumePath = options.GetValue("resume")
        };
        var scan = options.FullPortScan
            ? await scanner.ScanAllPortsAsync(scope, selectedHosts, template, progress: progress, options: scanOptions).ConfigureAwait(false)
            : await scanner.DiscoverAsync(scope, template, progress: progress, options: scanOptions).ConfigureAwait(false);

        var dhcpServer = options.GetValue("dhcp-server");
        if (!string.IsNullOrWhiteSpace(dhcpServer))
        {
            try
            {
                var leases = await new DhcpLeaseInventorySource().CollectAsync(dhcpServer).ConfigureAwait(false);
                scan = scan with { Hosts = ScanLeaseEnrichment.Apply(scan.Hosts, leases.Observations).ToArray() };
                foreach (var warning in leases.Warnings)
                    scan = scan with { Warnings = scan.Warnings.Concat([warning]).ToArray() };
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or TimeoutException)
            {
                scan = scan with { Warnings = scan.Warnings.Concat(["DHCP lease lookup failed: " + ex.Message]).ToArray() };
            }
        }

        var csvPath = options.GetValue("csv");
        if (!string.IsNullOrWhiteSpace(csvPath)) ScanResultCsvExporter.WriteFile(scan, csvPath);

        var adDomain = options.GetValue("domain");
        if (!string.IsNullOrWhiteSpace(adDomain))
        {
            try
            {
                var directory = await new ActiveDirectoryInventorySource(adDomain, options.GetValue("credential-target"),
                    domainController: options.GetValue("dc")).CollectAsync().ConfigureAwait(false);
                var computers = directory.Observations.Where(item => item.Kind == ObservationKind.AdComputer).ToArray();
                scan = scan with { Hosts = ScanDirectoryEnrichment.Apply(scan.Hosts, computers).ToArray() };
                foreach (var warning in directory.Warnings)
                    scan = scan with { Warnings = scan.Warnings.Concat([warning]).ToArray() };
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or TimeoutException
                                       or System.DirectoryServices.Protocols.LdapException)
            {
                scan = scan with { Warnings = scan.Warnings.Concat(["Active Directory lookup failed: " + ex.Message]).ToArray() };
            }
        }
        var findings = scan.Warnings.Select((warning, index) => new DiagnosticFinding
        {
            Code = "NETWORK_SCAN_PARTIAL", Severity = Severity.Warning,
            Message = new Redactor().RedactText(warning),
            Evidence = new Dictionary<string, object?> { ["index"] = index }
        }).ToList();
        if (scan.Hosts.Count == 0)
            findings.Add(new DiagnosticFinding { Code = "NETWORK_SCAN_NO_HOSTS", Severity = Severity.Warning, Message = "No responsive hosts were identified in the explicit scope." });

        var verdict = scan.IsPartial || scan.Hosts.Count == 0 ? Verdict.Warning : Verdict.Ok;
        var duration = DateTimeOffset.UtcNow - started;
        var report = new NetworkRangeReportResult
        {
            Kind = "report", Target = scope, Verdict = verdict, TimestampUtc = started, Duration = duration,
            Summary = scan.Stage + " found " + scan.Hosts.Count + " responsive host(s) in " + scope + ".",
            Findings = findings, Data = new Dictionary<string, object?> { ["attempts"] = scan.Attempts, ["budgetProfile"] = scan.BudgetProfile },
            Scan = scan, LocalAdapters = localAdapters, LocalWebBindings = localWebBindings.Bindings,
            LocalWebBindingWarnings = localWebBindings.Warnings, Scope = scope, AuthorizationAcknowledged = true, AuthorizedBy = Environment.UserName
        };

        var markdown = RenderCidrReportMarkdown(report);
        if (outputPath is not null) WriteNetworkReportFile(markdown, outputPath);
        if (options.Json)
            WriteJson(CreateEnvelope("report", report, verdict, findings, started, duration));
        else if (outputPath is null)
            Console.Out.Write(markdown);
        else
            Console.Out.WriteLine("Markdown report written to " + Path.GetFullPath(outputPath));

        return verdict switch
        {
            Verdict.Ok => ExitCodes.Ok,
            Verdict.Warning or Verdict.Failed => ExitCodes.DiagnosticFailure,
            _ => ExitCodes.Inconclusive
        };
    }

    internal const string ProgressPrefix = "@@TBNDX_PROGRESS ";

    private static void WriteScanProgress(NetworkScanProgress progress)
    {
        var payload = new
        {
            stage = progress.Stage,
            completedTargets = progress.CompletedTargets,
            totalTargets = progress.TotalTargets,
            attempts = progress.Attempts,
            hostIpAddress = progress.HostIpAddress,
            host = progress.Host,
            isHostComplete = progress.IsHostComplete,
            scannedPorts = progress.ScannedPorts,
            totalPorts = progress.TotalPorts,
            openPorts = progress.OpenPorts
        };
        Console.Error.WriteLine(ProgressPrefix + JsonSerializer.Serialize(payload, JsonOptions));
        Console.Error.Flush();
    }

    private static string FormatLease(NetworkScanHost host)
    {
        if (string.IsNullOrWhiteSpace(host.DhcpHostName) && string.IsNullOrWhiteSpace(host.DhcpLeaseState))
            return "none";
        var name = string.IsNullOrWhiteSpace(host.DhcpHostName) ? "no-hostname" : host.DhcpHostName;
        var state = string.IsNullOrWhiteSpace(host.DhcpLeaseState) ? "unknown" : host.DhcpLeaseState;
        return name + " (" + state + ")";
    }

    private static string FormatDirectory(NetworkScanHost host)
    {
        if (string.IsNullOrWhiteSpace(host.AdHostName) && string.IsNullOrWhiteSpace(host.AdNetbiosName))
            return "none";
        var name = string.IsNullOrWhiteSpace(host.AdHostName) ? host.AdNetbiosName! : host.AdHostName!;
        var operatingSystem = string.IsNullOrWhiteSpace(host.AdOperatingSystem) ? string.Empty : " (" + host.AdOperatingSystem + ")";
        return name + operatingSystem;
    }

    private static string RenderCidrReportMarkdown(NetworkRangeReportResult report)
    {
        var redactor = new Redactor();
        var scan = report.Scan;
        var builder = new StringBuilder();
        builder.AppendLine("# Toolbox-NetDx Network Inventory Report");
        builder.AppendLine();
        builder.AppendLine("- **Generated (UTC):** " + report.TimestampUtc.ToString("O", CultureInfo.InvariantCulture));
        builder.AppendLine("- **Scope:** " + EscapeMarkdown(report.Scope, redactor));
        builder.AppendLine("- **Stage:** " + EscapeMarkdown(scan.Stage, redactor));
        builder.AppendLine("- **Template / budget:** " + EscapeMarkdown(scan.TemplateName + " / " + scan.BudgetProfile, redactor));
        builder.AppendLine("- **Verdict:** " + report.Verdict);
        builder.AppendLine("- **Responsive hosts:** " + scan.Hosts.Count);
        builder.AppendLine("- **Attempts:** " + scan.Attempts + " / " + scan.MaximumAttempts);
        builder.AppendLine("- **Duration:** " + scan.Duration.ToString("c", CultureInfo.InvariantCulture));
        builder.AppendLine("- **Authorization:** acknowledged by " + EscapeMarkdown(report.AuthorizedBy, redactor));
        if (scan.IsPartial) builder.AppendLine("- **Completeness:** partial (" + EscapeMarkdown(scan.StopReason ?? "source warning", redactor) + ")");
        builder.AppendLine();
        builder.AppendLine("## Scanner interfaces");
        builder.AppendLine();
        var reportedAdapters = report.LocalAdapters.Where(adapter => adapter.IsOperational).ToArray();
        var suppressedAdapters = report.LocalAdapters.Count - reportedAdapters.Length;
        if (suppressedAdapters > 0) builder.AppendLine(suppressedAdapters + " address-less Windows filter/pseudo adapter(s) were omitted.");
        foreach (var adapter in reportedAdapters)
        {
            var addresses = string.Join(", ", adapter.Addresses.Select(item => item.Address + "/" + item.PrefixLength));
            builder.AppendLine("- **" + EscapeMarkdown(adapter.Name, redactor) + "** (" + EscapeMarkdown(adapter.Status, redactor) + "): addresses " + EscapeMarkdown(addresses, redactor) + "; MAC " + EscapeMarkdown(adapter.MacAddress, redactor) + "; gateways " + EscapeMarkdown(string.Join(", ", adapter.Gateways), redactor) + "; DNS " + EscapeMarkdown(string.Join(", ", adapter.DnsServers), redactor));
        }
        builder.AppendLine();
        builder.AppendLine("## Local IIS hosted-domain bindings");
        builder.AppendLine();
        if (report.LocalWebBindings.Count == 0) builder.AppendLine("No local IIS binding names were available.");
        else foreach (var binding in report.LocalWebBindings)
            builder.AppendLine("- " + EscapeMarkdown(binding.HostName, redactor) + " (" + EscapeMarkdown(binding.Protocol, redactor) + " " + binding.Port + ", bind " + EscapeMarkdown(binding.BindingIp, redactor) + ")");
        foreach (var warning in report.LocalWebBindingWarnings) builder.AppendLine("- Warning: " + EscapeMarkdown(warning, redactor));
        builder.AppendLine();
        builder.AppendLine("## Devices");
        builder.AppendLine();
        builder.AppendLine("| Hostname | IPs by observed NIC | MAC | Open ports | Services | Full sweep | SNMP | SNMP detail | SNMP description | Device type | Hosted domains (certificate SANs) | DHCP lease | Directory |");
        builder.AppendLine("|---|---|---|---|---|---|---|---|---|---|---|---|---|");
        foreach (var host in scan.Hosts)
        {
            var nics = string.Join("; ", host.AddressesByNic.Select(nic => nic.Name + " (" + nic.EvidenceSource + "): " + string.Join(",", nic.Addresses)));
            var domains = host.HostedDomains.Count == 0 ? "none observed" : string.Join(",", host.HostedDomains);
            var snmpStatus = host.SnmpChecked ? host.SnmpStatus : "NotAvailable (not checked)";
            builder.AppendLine("| " + EscapeMarkdown(host.HostName ?? "unknown", redactor)
                + " | " + EscapeMarkdown(nics, redactor)
                + " | " + EscapeMarkdown(host.MacAddress ?? "unknown", redactor)
                + " | " + EscapeMarkdown(string.Join(",", host.OpenPorts), redactor)
                + " | " + EscapeMarkdown(host.Services.Count == 0
                    ? "none identified"
                    : string.Join("; ", host.Services.Select(service => service.Port + "/" + service.Service)), redactor)
                + " | " + (scan.Stage == "full-port-scan" ? (host.FullPortScanComplete ? "complete" : "incomplete") : "not run")
                + " | " + EscapeMarkdown(snmpStatus, redactor)
                + " | " + EscapeMarkdown(host.SnmpDetail, redactor)
                + " | " + EscapeMarkdown(host.SystemDescription ?? "unknown", redactor)
                + " | " + EscapeMarkdown(host.DeviceType, redactor)
                + " | " + EscapeMarkdown(domains, redactor)
                + " | " + EscapeMarkdown(FormatLease(host), redactor)
                + " | " + EscapeMarkdown(FormatDirectory(host), redactor) + " |");
        }
        builder.AppendLine();
        builder.AppendLine("Remote per-NIC addresses come from SNMPv2c IF-MIB when available; otherwise NIC/MAC evidence is from the scanner neighbor cache and may be incomplete. Hosted domains are DNS/IIS binding names or certificate SANs observed only on configured TLS ports; this is not exhaustive virtual-host enumeration.");
        if (scan.Stage == "host-discovery") builder.AppendLine("To scan every TCP port on selected hosts, run a second report with --full-port-scan --hosts <ip1,ip2,...> and the same explicit scope and acknowledgement.");
        builder.AppendLine();
        builder.AppendLine("## Warnings");
        builder.AppendLine();
        if (scan.Warnings.Count == 0) builder.AppendLine("None.");
        else foreach (var warning in scan.Warnings) builder.AppendLine("- " + EscapeMarkdown(warning, redactor));
        return builder.ToString();
    }

    private static string RenderNetworkReportMarkdown(NetworkReportResult report)
    {
        var redactor = new Redactor();
        var builder = new StringBuilder();
        builder.AppendLine("# Toolbox-NetDx Network Report");
        builder.AppendLine();
        builder.AppendLine($"- **Generated (UTC):** {report.TimestampUtc:O}");
        builder.AppendLine($"- **Target:** {EscapeMarkdown(report.Target, redactor)}");
        builder.AppendLine($"- **Verdict:** {report.Verdict}");
        builder.AppendLine($"- **Summary:** {EscapeMarkdown(report.Summary ?? "No summary was provided.", redactor)}");
        builder.AppendLine($"- **Authorized scope:** {EscapeMarkdown(report.Scope, redactor)} (acknowledged by {EscapeMarkdown(report.AuthorizedBy, redactor)})");
        builder.AppendLine();
        builder.AppendLine("## Host environment");
        builder.AppendLine();
        builder.AppendLine($"- **OS:** {EscapeMarkdown(report.Environment.Os, redactor)} ({report.Environment.OsArchitecture})");
        builder.AppendLine($"- **Process architecture:** {report.Environment.ProcessArchitecture}");
        builder.AppendLine($"- **Runtime:** {EscapeMarkdown(report.Environment.Framework, redactor)}");
        builder.AppendLine("- **Components:** " + (report.Components.Count == 0
            ? "none detected"
            : string.Join("; ", report.Components.Select(component => $"{EscapeMarkdown(component.Key, redactor)}: {EscapeMarkdown(component.Value, redactor)}"))));
        builder.AppendLine();
        builder.AppendLine("## Local IIS hosted-domain bindings");
        builder.AppendLine();
        if (report.LocalWebBindings.Count == 0) builder.AppendLine("No local IIS binding names were available.");
        else foreach (var binding in report.LocalWebBindings)
            builder.AppendLine("- " + EscapeMarkdown(binding.HostName, redactor) + " (" + EscapeMarkdown(binding.Protocol, redactor) + " " + binding.Port + ", bind " + EscapeMarkdown(binding.BindingIp, redactor) + ")");
        foreach (var warning in report.LocalWebBindingWarnings) builder.AppendLine("- Warning: " + EscapeMarkdown(warning, redactor));
        builder.AppendLine();
        builder.AppendLine("## Local adapters");
        builder.AppendLine();
        if (report.Adapters.Count == 0)
        {
            builder.AppendLine("No adapter details were available.");
        }
        else
        {
            foreach (var adapter in report.Adapters)
            {
                builder.AppendLine($"### {EscapeMarkdown(adapter.Name, redactor)} — {EscapeMarkdown(adapter.Status, redactor)}");
                builder.AppendLine($"- **Description:** {EscapeMarkdown(adapter.Description, redactor)}");
                builder.AppendLine($"- **Addresses:** {EscapeMarkdown(string.Join(", ", adapter.Addresses.Select(address => $"{address.Address}/{address.PrefixLength} ({address.AddressFamily})")), redactor)}");
                builder.AppendLine($"- **Gateways:** {EscapeMarkdown(string.Join(", ", adapter.Gateways), redactor)}");
                builder.AppendLine($"- **DNS servers:** {EscapeMarkdown(string.Join(", ", adapter.DnsServers), redactor)}");
            }
        }
        builder.AppendLine();
        builder.AppendLine("## Layered diagnosis");
        builder.AppendLine();
        builder.AppendLine($"Resolved address: {EscapeMarkdown(report.Diagnosis.ResolvedAddress ?? "unknown", redactor)}; system proxy used: {report.Diagnosis.SystemProxyUsed}.");
        builder.AppendLine();
        foreach (var lead in DiagnosisPresentation.LeadLines(report.Diagnosis))
        {
            builder.AppendLine(EscapeMarkdown(lead, redactor));
        }
        if (report.Diagnosis.FirstFailingLayer is not null) builder.AppendLine();
        builder.AppendLine("| Layer | Verdict | Duration (ms) | Detail |");
        builder.AppendLine("|---|---:|---:|---|");
        foreach (var entry in report.Diagnosis.Timeline)
            builder.AppendLine($"| {EscapeMarkdown(entry.Layer, redactor)} | {entry.Verdict} | {entry.Duration.TotalMilliseconds:0.##} | {EscapeMarkdown(entry.Detail ?? string.Empty, redactor)} |");
        builder.AppendLine();
        builder.AppendLine("## Findings");
        builder.AppendLine();
        if (report.Findings.Count == 0)
            builder.AppendLine("No findings.");
        else
            foreach (var finding in report.Findings)
            {
                builder.AppendLine($"- **{finding.Severity} — {EscapeMarkdown(finding.Code, redactor)}:** {EscapeMarkdown(finding.Message, redactor)}");
                if (!string.IsNullOrWhiteSpace(finding.Remedy)) builder.AppendLine($"  - Remedy: {EscapeMarkdown(finding.Remedy, redactor)}");
            }
        return builder.ToString();
    }

    private static string[] ReadSelectedHostsFile(string path)
    {
        var fullPath = Path.GetFullPath(path);
        var info = new FileInfo(fullPath);
        if (!info.Exists) throw new ArgumentException("Host list file does not exist: " + fullPath);
        if (info.Length > 4 * 1024 * 1024) throw new ArgumentException("Host list files are limited to 4 MiB.");
        var hosts = File.ReadLines(fullPath).Select(line => line.Trim())
            .Where(line => line.Length > 0 && !line.StartsWith("#", StringComparison.Ordinal))
            .Take(65537).ToArray();
        if (hosts.Length > 65536) throw new ArgumentException("Host list files may contain at most 65,536 entries.");
        return hosts;
    }

    private static string EscapeMarkdown(string value, Redactor redactor)
        => redactor.RedactText(value).Replace("&", "&amp;", StringComparison.Ordinal)
            .Replace("<", "&lt;", StringComparison.Ordinal).Replace(">", "&gt;", StringComparison.Ordinal)
            .Replace("|", "\\|", StringComparison.Ordinal).Replace("`", "\\`", StringComparison.Ordinal)
            .Replace("\r", " ", StringComparison.Ordinal).Replace("\n", " ", StringComparison.Ordinal);

    private static void WriteNetworkReportFile(string markdown, string path)
    {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
        File.WriteAllText(fullPath, markdown, new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
    }

    private static void WriteDiagnosisText(LayeredDiagnosisReport report)
    {
        var redactor = new Redactor();
        Console.Out.WriteLine(report.Summary);
        Console.Out.WriteLine($"Target: {redactor.RedactUrl(report.Url)}; resolved: {report.ResolvedAddress ?? "unknown"}; system proxy: {report.SystemProxyUsed}");
        foreach (var line in DiagnosisPresentation.LeadLines(report))
            Console.Out.WriteLine(redactor.RedactText(line));
        foreach (var line in DiagnosisPresentation.TimelineLines(report))
            Console.Out.WriteLine(redactor.RedactText(line));
        foreach (var finding in report.Findings)
            Console.Out.WriteLine($"{finding.Severity}: {redactor.RedactText(finding.Message)}");
    }

    private static async Task<int> RunInventoryAsync(CliArguments options)
    {
        if (options.Positionals.Count != 0)
            throw new ArgumentException("Usage: tbndx inventory [--source all|tailscale|ad|arp|dhcp] [--dhcp-server <hostname-or-ip>] [--domain <dns-domain>] [--dc <dc-host-or-ip>] [--credential-target <Credential Manager target>] [--csv <path>] [--json]");

        var source = options.GetValue("source") ?? "all";
        var domain = options.GetValue("domain");
        var credentialTarget = options.GetValue("credential-target");
        var domainController = options.GetValue("dc");
        var dhcpServer = options.GetValue("dhcp-server");
        var started = DateTimeOffset.UtcNow;

        InventoryReport report;
        try
        {
            report = await new InventoryService().CollectAsync(source, domain, credentialTarget, domainController, dhcpServer).ConfigureAwait(false);
        }
        catch (ArgumentException) { throw; }
        catch (Exception ex)
        {
            var duration = DateTimeOffset.UtcNow - started;
            var finding = new DiagnosticFinding
            {
                Code = "INVENTORY_FAILED",
                Severity = Severity.Error,
                Message = ex.Message,
                Remedy = "Check source availability and permissions; for DHCP, specify an authorized server with --dhcp-server.",
                Evidence = new Dictionary<string, object?> { ["source"] = source }
            };
            report = new InventoryReport
            {
                Verdict = Verdict.Inconclusive,
                Findings = [finding],
                Duration = duration,
                Summary = "Inventory did not complete.",
                Document = new InventoryDocument
                {
                    Devices = [], GeneratedAtUtc = DateTimeOffset.UtcNow, Sources = [], SourceWarnings = [ex.Message]
                }
            };
        }

        var csvPath = options.GetValue("csv");
        if (csvPath is not null) InventoryCsvExporter.WriteFile(report.Document, csvPath);
        if (options.Json)
        {
            WriteJson(CreateEnvelope("inventory", report.Document, report.Verdict, report.Findings, started, report.Duration));
        }
        else
        {
            WriteInventoryText(report, csvPath);
        }
        return report.Verdict switch
        {
            Verdict.Ok => ExitCodes.Ok,
            Verdict.Warning => ExitCodes.Inconclusive,
            Verdict.Failed => ExitCodes.DiagnosticFailure,
            _ => ExitCodes.Inconclusive
        };
    }

    private static void WriteInventoryText(InventoryReport report, string? csvPath)
    {
        var redactor = new Redactor();
        Console.Out.WriteLine(report.Summary);
        Console.Out.WriteLine($"Sources: {string.Join(", ", report.Document.Sources)}");
        if (report.Document.Devices.Count > 0)
        {
            Console.Out.WriteLine();
            var nameHeader = "NAME";
            var classHeader = "CLASS";
            var confidenceHeader = "CONF";
            Console.Out.WriteLine($"{nameHeader,-34} {classHeader,-14} {confidenceHeader,5}  ADDRESSES  MAC  OWNER");
            foreach (var device in report.Document.Devices)
            {
                var name = redactor.RedactText(device.PrimaryName ?? device.Id);
                var addresses = string.Join(",", device.Addresses.Select(item => item.Address));
                var macs = string.Join(",", device.Addresses.Select(item => item.Mac).Where(mac => mac is not null).Distinct(StringComparer.OrdinalIgnoreCase));
                var owners = string.Join(",", device.Identity.Where(claim => claim.Type == "owner").Select(claim => claim.Value).Distinct(StringComparer.OrdinalIgnoreCase));
                Console.Out.WriteLine($"{Truncate(name, 34),-34} {device.Classification,-14} {device.Confidence,5:0.00}  {Truncate(addresses, 42)}  {Truncate(macs, 17)}  {redactor.RedactText(owners)}");
                foreach (var finding in device.Findings)
                    Console.Out.WriteLine($"  {finding.Severity} {finding.Code}: {redactor.RedactText(finding.Message)}");
            }
        }
        foreach (var warning in report.Document.SourceWarnings)
            Console.Out.WriteLine($"WARNING: {redactor.RedactText(warning)}");
        if (csvPath is not null) Console.Out.WriteLine($"CSV: {Path.GetFullPath(csvPath)}");
    }

    private static string Truncate(string value, int length)
        => value.Length <= length ? value : value[..Math.Max(0, length - 1)] + "…";

    private static async Task<int> RunProbeAsync(CliArguments options)
    {
        if (options.Positionals.Count != 0)
            throw new ArgumentException("Usage: tbndx probe --target <host-or-ip> --scope <exact-host-or-cidr> --ports <p1,p2,...> --ack-authorized [--timeout-ms <n>] [--json]");
        var target = options.GetValue("target") ?? throw new ArgumentException("--target is required.");
        var scope = options.GetValue("scope") ?? throw new ArgumentException("--scope is required for active probes.");
        if (!options.Authorized) throw new ArgumentException("Active probes require --ack-authorized. Only probe systems you are authorized to test.");
        if (!IsWithinExplicitScope(target, scope))
            throw new ArgumentException("Target is outside --scope. CIDR scope requires a literal IP target; tbndx never expands a range or pivots from discovered hosts.");

        var portsText = options.GetValue("ports") ?? "443";
        var ports = portsText.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            .Select(text => int.TryParse(text, out var port) && port is >= 1 and <= 65535 ? port : throw new ArgumentException($"Invalid port '{text}'."))
            .Distinct().ToArray();
        if (ports.Length is < 1 or > 256) throw new ArgumentException("--ports must contain between 1 and 256 distinct ports.");
        var timeoutMs = ParseInt(options.GetValue("timeout-ms"), 3000, 100, 30000, "timeout-ms");
        var started = DateTimeOffset.UtcNow;
        AppendAuthorizationAudit("probe", scope, target);

        var probe = new EndpointProbe();
        var results = new List<TcpProbeResult>(ports.Length);
        foreach (var port in ports)
            results.Add(await probe.ProbeTcpAsync(target, port, TimeSpan.FromMilliseconds(timeoutMs)).ConfigureAwait(false));

        var failed = results.Any(result => result.State != TcpProbeState.Open);
        var findings = results.Where(result => result.State != TcpProbeState.Open).Select(result => new DiagnosticFinding
        {
            Code = $"TCP_{result.State.ToString().ToUpperInvariant()}",
            Severity = result.State is TcpProbeState.Refused or TcpProbeState.Unreachable ? Severity.Error : Severity.Warning,
            Message = $"{target}:{result.Port} is {result.State.ToString().ToLowerInvariant()}.",
            Evidence = new Dictionary<string, object?> { ["target"] = target, ["port"] = result.Port, ["address"] = result.Address, ["detail"] = result.Detail }
        }).ToArray();
        var duration = DateTimeOffset.UtcNow - started;
        var report = new ProbeReport
        {
            Kind = "probe", Target = target, Verdict = failed ? Verdict.Failed : Verdict.Ok,
            TimestampUtc = started, Duration = duration,
            Summary = $"TCP probe {target}: {results.Count(result => result.State == TcpProbeState.Open)}/{results.Count} port(s) open.",
            Findings = findings, Data = new Dictionary<string, object?>(),
            Scope = scope, AuthorizationAcknowledged = true, AuthorizedBy = Environment.UserName,
            Results = results
        };
        if (options.Json)
            WriteJson(CreateEnvelope("probe", report, report.Verdict, findings, started, duration));
        else
            WriteProbeText(report);
        return failed ? ExitCodes.DiagnosticFailure : ExitCodes.Ok;
    }

    private static void WriteProbeText(ProbeReport report)
    {
        var redactor = new Redactor();
        Console.Out.WriteLine(report.Summary);
        Console.Out.WriteLine($"Authorized scope: {redactor.RedactText(report.Scope)} (acknowledged by {redactor.RedactText(report.AuthorizedBy)})");
        foreach (var result in report.Results)
        {
            var detail = result.Address is null ? "" : $" [{result.Address}]";
            var message = string.IsNullOrWhiteSpace(result.Detail) ? "" : $" — {result.Detail}";
            Console.Out.WriteLine($"{result.State.ToString().ToUpperInvariant(),-12} {report.Target}:{result.Port}{detail} ({result.DurationMs:0.##} ms){redactor.RedactText(message)}");
        }
    }

    private static async Task<int> RunCheckAsync(CliArguments options)
    {
        if (options.Positionals.Count != 0)
            throw new ArgumentException("Usage: tbndx check --type tcp|http|dns|tls --target <host-or-url> [--port <n>] [--warning-ms <n>] [--critical-ms <n>] [--timeout-ms <n>]");
        var checkType = (options.GetValue("type") ?? throw new ArgumentException("--type is required.")).ToLowerInvariant();
        var target = options.GetValue("target") ?? throw new ArgumentException("--target is required.");
        var warningMs = ParseDouble(options.GetValue("warning-ms"), 1000, 0, 600000, "warning-ms");
        var criticalMs = ParseDouble(options.GetValue("critical-ms"), 3000, 1, 600000, "critical-ms");
        if (warningMs >= criticalMs) throw new ArgumentException("--warning-ms must be less than --critical-ms.");
        var timeoutMs = ParseInt(options.GetValue("timeout-ms"), 5000, 100, 60000, "timeout-ms");
        var port = ParseInt(options.GetValue("port"), checkType == "http" ? 443 : 443, 1, 65535, "port");
        var checks = new NagiosCheckService();
        var started = DateTimeOffset.UtcNow;
        NagiosCheckResult result = checkType switch
        {
            "tcp" => await checks.CheckTcpAsync(target, port, TimeSpan.FromMilliseconds(timeoutMs), warningMs, criticalMs).ConfigureAwait(false),
            "http" => await checks.CheckHttpAsync(ParseUri(target), TimeSpan.FromMilliseconds(timeoutMs), warningMs, criticalMs).ConfigureAwait(false),
            "dns" => await checks.CheckDnsAsync(target, ParseDnsType(options.GetValue("dns-type") ?? "A"), TimeSpan.FromMilliseconds(timeoutMs), warningMs, criticalMs).ConfigureAwait(false),
            "tls" => await checks.CheckTlsAsync(target, port, TimeSpan.FromMilliseconds(timeoutMs), warningMs, criticalMs).ConfigureAwait(false),
            _ => throw new ArgumentException("--type must be one of tcp, http, dns, tls.")
        };
        if (options.Json)
        {
            var verdict = result.Status switch
            {
                NagiosStatus.Ok => Verdict.Ok,
                NagiosStatus.Warning => Verdict.Warning,
                NagiosStatus.Critical => Verdict.Failed,
                _ => Verdict.Inconclusive
            };
            var elapsed = DateTimeOffset.UtcNow - started;
            WriteJson(CreateEnvelope("check", result, verdict, [], started, elapsed));
        }
        else
        {
            Console.Out.WriteLine(result.FormatStdout());
        }
        return result.ExitCode;
    }

    private static DnsRecordType ParseDnsType(string text)
        => Enum.TryParse<DnsRecordType>(text, true, out var type) && type != DnsRecordType.Unknown && Enum.IsDefined(type)
            ? type
            : throw new ArgumentException($"Unsupported DNS record type '{text}'.");

    private static Uri ParseUri(string target)
    {
        var candidate = target.Contains("://", StringComparison.Ordinal) ? target : "https://" + target;
        return Uri.TryCreate(candidate, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https"
            ? uri
            : throw new ArgumentException("HTTP target must be a valid http:// or https:// URL.");
    }

    private static int ParseInt(string? text, int defaultValue, int minimum, int maximum, string name)
    {
        if (text is null) return defaultValue;
        if (!int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var value) || value < minimum || value > maximum)
            throw new ArgumentException($"--{name} must be an integer from {minimum} through {maximum}.");
        return value;
    }

    private static double ParseDouble(string? text, double defaultValue, double minimum, double maximum, string name)
    {
        if (text is null) return defaultValue;
        if (!double.TryParse(text, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var value)
            || value < minimum || value > maximum)
            throw new ArgumentException($"--{name} must be a number from {minimum} through {maximum}.");
        return value;
    }

    private static bool IsWithinExplicitScope(string target, string scope)
    {
        foreach (var item in scope.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            if (string.Equals(item.TrimEnd('.'), target.TrimEnd('.'), StringComparison.OrdinalIgnoreCase)) return true;
            if (item.Contains('/', StringComparison.Ordinal) && IPAddress.TryParse(target, out var address)
                && IsAddressInCidr(address, item)) return true;
        }
        return false;
    }

    private static bool IsAddressInCidr(IPAddress address, string cidr)
    {
        var parts = cidr.Split('/', 2);
        if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var network)) return false;
        var addressBytes = address.GetAddressBytes();
        var networkBytes = network.GetAddressBytes();
        if (addressBytes.Length != networkBytes.Length || !int.TryParse(parts[1], out var prefix) || prefix < 0 || prefix > addressBytes.Length * 8) return false;
        var wholeBytes = prefix / 8;
        var remainingBits = prefix % 8;
        for (var i = 0; i < wholeBytes; i++) if (addressBytes[i] != networkBytes[i]) return false;
        if (remainingBits == 0) return true;
        var mask = (byte)(0xFF << (8 - remainingBits));
        return (addressBytes[wholeBytes] & mask) == (networkBytes[wholeBytes] & mask);
    }

    private static string RedactAuditValue(Redactor redactor, string value)
        => Uri.TryCreate(value, UriKind.Absolute, out _) ? redactor.RedactUrl(value) : redactor.RedactText(value);

    private static void AppendAuthorizationAudit(string command, string scope, string target)
    {
        var directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Toolbox-NetDx");
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "active-probe-audit.jsonl");
        var redactor = new Redactor();
        var record = new
        {
            timestampUtc = DateTimeOffset.UtcNow,
            command,
            scope = RedactAuditValue(redactor, scope),
            target = RedactAuditValue(redactor, target),
            acknowledged = true,
            user = Environment.UserName
        };
        File.AppendAllText(path, JsonSerializer.Serialize(record, JsonOptions) + Environment.NewLine, new System.Text.UTF8Encoding(false));
    }

    private static void WriteJson(object value)
    {
        var json = JsonSerializer.Serialize(value, JsonOptions);
        Console.Out.WriteLine(new Redactor().RedactJson(json));
    }

    private static JsonEnvelope CreateEnvelope(string command, object result, Verdict verdict,
        IReadOnlyList<DiagnosticFinding> findings, DateTimeOffset started, TimeSpan duration)
    {
        var redactor = new Redactor();
        return new JsonEnvelope
        {
            SchemaVersion = "1.0",
            Tool = new ToolInfo(ToolIdentity.Name, ToolIdentity.Version),
            Command = command,
            TimestampUtc = started,
            Verdict = verdict,
            DurationMs = (long)duration.TotalMilliseconds,
            Result = result,
            Findings = findings,
            Capabilities = CapabilityFlags.Describe(),
            Redaction = new RedactionInfo(true, redactor.AppliedRules)
        };
    }

    private static Dictionary<string, string> DetectDrivers()
    {
        var drivers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var systemDirectory = Environment.GetFolderPath(Environment.SpecialFolder.System);
        drivers["npcap"] = File.Exists(Path.Combine(systemDirectory, "Npcap.dll")) ? "installed" : "not-installed";
        var bundledWinDivert = Path.Combine(AppContext.BaseDirectory, "third-party", "windivert", "WinDivert.dll");
        drivers["windivert-bundled"] = File.Exists(bundledWinDivert) ? "installed" : "not-installed";
        drivers["broker"] = File.Exists(@"\\.\pipe\toolbox-netdx.broker.v1") ? "running" : "not-running";
        return drivers;
    }

    private static int PrintUsage(string? command = null)
    {
        var name = ToolIdentity.Name;
        Console.Error.WriteLine($"{name} {ToolIdentity.Version} - network diagnostics workbench");
        Console.Error.WriteLine();
        Console.Error.WriteLine("Usage:");
        Console.Error.WriteLine($"  {name} doctor [--json]");
        Console.Error.WriteLine($"  {name} dns <name> [--type A|AAAA|CNAME|MX|TXT|NS|SOA|PTR|SRV|CAA] [--server <ip>] [--timeout-ms <n>] [--json]");
        Console.Error.WriteLine($"  {name} adapters [--json]");
        Console.Error.WriteLine($"  {name} route get <ipv4-or-ipv6-address> [--json]");
        Console.Error.WriteLine($"  {name} http <url> [--method HEAD|GET] [--timeout-ms <n>] [--json]");
        Console.Error.WriteLine($"  {name} tls <host> [--port <n>] [--sni <name>] [--json]");
        Console.Error.WriteLine($"  {name} diagnose <http-or-https-url> --scope <exact-host> --ack-authorized [--json]");
        Console.Error.WriteLine($"  {name} report <http-or-https-url> --scope <exact-host> --ack-authorized [--timeout-ms <n>] [--out <file.md>] [--json]");
        Console.Error.WriteLine($"  {name} report --scope <ipv4-cidr> --template <name> --ack-authorized [--budget-profile quick|conservative|extended] [--full-port-scan (--hosts <ip1,ip2,...>|--hosts-file <file.txt>)] [--checkpoint <file.json>] [--resume <file.json>] [--dhcp-server <host>] [--csv <file.csv>] [--out <file.md>] [--json]");
        Console.Error.WriteLine($"  {name} templates list|import <file.json>|export <name> --out <file.json>");
        Console.Error.WriteLine($"  {name} inventory [--source all|tailscale|ad|arp|dhcp] [--dhcp-server <hostname-or-ip>] [--domain <dns-domain>] [--dc <dc-host-or-ip>] [--credential-target <target>] [--csv <path>] [--json]");
        Console.Error.WriteLine($"  {name} probe --target <host-or-ip> --scope <exact-host-or-cidr> --ports <p1,p2,...> --ack-authorized [--json]");
        Console.Error.WriteLine($"  {name} check --type tcp|http|dns|tls --target <host-or-url> [--port <n>] [--warning-ms <n>] [--critical-ms <n>]");
        Console.Error.WriteLine($"  {name} compare <baseline-envelope.json> <current-envelope.json> [--json]");
        Console.Error.WriteLine($"  {name} sanitize <envelope.json> [--out <redacted.json>] [--json]");
        Console.Error.WriteLine($"  {name} proxy [--json]");
        Console.Error.WriteLine($"  {name} --help");
        Console.Error.WriteLine($"  {name} --version");
        Console.Error.WriteLine();
        Console.Error.WriteLine("Examples:");
        Console.Error.WriteLine($"  {name} adapters");
        Console.Error.WriteLine($"  {name} route get 192.0.2.15");
        Console.Error.WriteLine($"  {name} dns example.com --type A");
        Console.Error.WriteLine($"  {name} http https://example.com/ --method HEAD");
        Console.Error.WriteLine($"  {name} tls example.com --port 443");
        Console.Error.WriteLine($"  {name} diagnose https://api.example/health --scope api.example --ack-authorized");
        Console.Error.WriteLine($"  {name} report https://api.example/health --scope api.example --ack-authorized --out report.md");
        Console.Error.WriteLine($"  {name} report --scope 192.168.0.0/16 --template default --budget-profile quick --ack-authorized");
        Console.Error.WriteLine($"  {name} report --scope 192.168.0.0/16 --template default --budget-profile quick --ack-authorized");
        Console.Error.WriteLine($"  {name} report --scope 192.168.0.0/16 --template conservative --full-port-scan --hosts 192.168.0.1,192.168.0.10 --ack-authorized");
        Console.Error.WriteLine($"  {name} templates export default --out lan-template.json");
        Console.Error.WriteLine($"  {name} templates import lan-template.json");
        Console.Error.WriteLine($"  {name} inventory --source tailscale");
        Console.Error.WriteLine($"  {name} inventory --source arp  # passive local neighbor cache; no scan");
        Console.Error.WriteLine($"  {name} inventory --source dhcp --dhcp-server dhcp01.corp.example");
        Console.Error.WriteLine($"  {name} inventory --source ad --domain corp.example --dc dc01.tailnet.example --credential-target Toolbox-NetDx:AD:corp.example");
        Console.Error.WriteLine($"  {name} check --type tcp --target db01.corp.example --port 1433");
        Console.Error.WriteLine($"  {name} probe --target 192.0.2.15 --scope 192.0.2.0/24 --ports 443,636 --ack-authorized");
        Console.Error.WriteLine($"  {name} inventory --source tailscale --json  # machine-readable JSON; default output is human-readable text");
        if (command is not null) Console.Error.WriteLine($"Unknown command '{command}'.");
        return ExitCodes.UsageError;
    }
}

internal sealed record AdapterMapReport : DiagnosticResult
{
    public required IReadOnlyList<NetworkAdapterInfo> Adapters { get; init; }
}

internal sealed record RouteLookupReport : DiagnosticResult
{
    public required EffectiveRouteInfo Route { get; init; }
}

internal sealed record RouteLookupFailure : DiagnosticResult;

internal sealed record HttpTimingFailure : HttpTimingResult;

internal sealed record TlsInspectionFailure : TlsInspectionResult;

internal sealed record LayeredDiagnosisFailure : LayeredDiagnosisReport;

internal sealed record ProbeReport : DiagnosticResult
{
    public required string Scope { get; init; }
    public required bool AuthorizationAcknowledged { get; init; }
    public required string AuthorizedBy { get; init; }
    public required IReadOnlyList<TcpProbeResult> Results { get; init; }
}

internal sealed record NetworkReportResult : DiagnosticResult
{
    public required DoctorEnvironment Environment { get; init; }
    public required IReadOnlyDictionary<string, string> Components { get; init; }
    public required IReadOnlyList<NetworkAdapterInfo> Adapters { get; init; }
    public required IReadOnlyList<LocalWebBinding> LocalWebBindings { get; init; }
    public required IReadOnlyList<string> LocalWebBindingWarnings { get; init; }
    public required LayeredDiagnosisReport Diagnosis { get; init; }
    public required string Scope { get; init; }
    public required bool AuthorizationAcknowledged { get; init; }
    public required string AuthorizedBy { get; init; }
}

internal sealed record NetworkRangeReportResult : DiagnosticResult
{
    public required NetworkRangeScanResult Scan { get; init; }
    public required IReadOnlyList<NetworkAdapterInfo> LocalAdapters { get; init; }
    public required IReadOnlyList<LocalWebBinding> LocalWebBindings { get; init; }
    public required IReadOnlyList<string> LocalWebBindingWarnings { get; init; }
    public required string Scope { get; init; }
    public required bool AuthorizationAcknowledged { get; init; }
    public required string AuthorizedBy { get; init; }
}

internal sealed record CliArguments
{
    public bool ShowVersion { get; init; }
    public bool ShowHelp { get; init; }
    public bool Json { get; init; }
    public bool Authorized { get; init; }
    public bool FullPortScan { get; init; }
    public string? Command { get; init; }
    public IReadOnlyList<string> Positionals { get; init; } = [];
    public IReadOnlyDictionary<string, string> Options { get; init; } = new Dictionary<string, string>();
    public string? GetValue(string key) => Options.TryGetValue(key, out var value) ? value : null;

    public static CliArguments Parse(string[] args)
    {
        var showVersion = false;
        var showHelp = false;
        var json = false;
        var authorized = false;
        var fullPortScan = false;
        string? command = null;
        var positionals = new List<string>();
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        for (var index = 0; index < args.Length; index++)
        {
            var arg = args[index];
            if (arg is "--version" or "-v") { showVersion = true; continue; }
            if (arg is "--help" or "-h") { showHelp = true; continue; }
            if (arg == "--json") { json = true; continue; }
            if (arg == "--ack-authorized") { authorized = true; continue; }
            if (arg == "--full-port-scan") { fullPortScan = true; continue; }
            if (arg.StartsWith("--", StringComparison.Ordinal))
            {
                var equal = arg.IndexOf('=');
                var key = equal > 0 ? arg[2..equal] : arg[2..];
                if (key.Length == 0) throw new ArgumentException("Empty option name.");
                if (equal > 0) values[key] = arg[(equal + 1)..];
                else
                {
                    if (index + 1 >= args.Length || args[index + 1].StartsWith("-", StringComparison.Ordinal))
                        throw new ArgumentException($"Option '--{key}' requires a value.");
                    values[key] = args[++index];
                }
                continue;
            }
            if (arg.StartsWith("-", StringComparison.Ordinal)) throw new ArgumentException($"Unknown option '{arg}'.");
            if (command is null) command = arg;
            else positionals.Add(arg);
        }

        return new CliArguments { ShowVersion = showVersion, ShowHelp = showHelp, Json = json, Authorized = authorized, FullPortScan = fullPortScan, Command = command, Positionals = positionals, Options = values };
    }
}

internal sealed record DnsQueryFailure : DiagnosticResult;
