using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using NetDx.Core.Model;
using NetDx.Core.Network;
using Xunit;

namespace NetDx.Tests;

public sealed class HttpTlsTests
{
    [Fact]
    public async Task Http_timing_reports_status_and_nonnegative_phases_against_loopback()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var responder = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            await using var stream = client.GetStream();
            var buffer = new byte[4096];
            _ = await stream.ReadAsync(buffer);
            var response = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            await stream.WriteAsync(response);
        });

        try
        {
            var result = await new HttpTimingService().MeasureAsync(new Uri($"http://127.0.0.1:{port}/health"),
                "HEAD", TimeSpan.FromSeconds(3));
            await responder;

            Assert.Equal(200, result.StatusCode);
            Assert.Equal(Verdict.Ok, result.Verdict);
            Assert.True(result.TotalMs >= result.ConnectMs);
            Assert.True(result.DnsMs >= 0);
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task Layered_diagnosis_walks_the_stack_for_a_loopback_http_target()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var server = Task.Run(async () =>
        {
            for (var attempt = 0; attempt < 2; attempt++)
            {
                using var client = await listener.AcceptTcpClientAsync();
                await using var stream = client.GetStream();
                var buffer = new byte[4096];
                var bytesRead = await stream.ReadAsync(buffer);
                if (bytesRead > 0)
                {
                    var response = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    await stream.WriteAsync(response);
                }
            }
        });

        try
        {
            var uri = new Uri($"http://127.0.0.1:{port}/health");
            var report = await new LayeredDiagnosisService().DiagnoseAsync(uri, "127.0.0.1", TimeSpan.FromSeconds(4));
            await server;
            Assert.Equal(Verdict.Ok, report.Verdict);
            Assert.Equal(new[] { "interface", "dns", "route", "port", "tls", "http" }, report.Timeline.Select(item => item.Layer));
            Assert.Null(report.FirstFailingLayer);
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task Tls_inspector_reports_self_signed_certificate_without_sending_application_data()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        san.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(san.Build());
        using var generatedCertificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(3));
        const string certificatePassword = "local-test-only";
        var pfx = generatedCertificate.Export(X509ContentType.Pfx, certificatePassword);
        using var certificate = X509CertificateLoader.LoadPkcs12(pfx, certificatePassword,
            X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.Exportable);

        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var server = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            await using var ssl = new SslStream(client.GetStream(), leaveInnerStreamOpen: false);
            try
            {
                await ssl.AuthenticateAsServerAsync(certificate, clientCertificateRequired: false,
                    enabledSslProtocols: SslProtocols.None, checkCertificateRevocation: false);
                var oneByte = new byte[1];
                try { _ = await ssl.ReadAsync(oneByte); } catch (IOException) { }
                return (Exception?)null;
            }
            catch (Exception ex)
            {
                return ex;
            }
        });

        try
        {
            TlsInspectionResult result;
            try
            {
                result = await new TlsInspectionService().InspectAsync("127.0.0.1", port, "localhost", TimeSpan.FromSeconds(5));
            }
            catch (Exception clientError)
            {
                var serverError = await server;
                throw new Xunit.Sdk.XunitException($"Client TLS error: {clientError.Message}; server TLS error: {serverError?.Message ?? "none"}");
            }
            var serverErrorAfterSuccess = await server;
            Assert.Null(serverErrorAfterSuccess);
            Assert.Contains("CN=localhost", result.CertificateSubject);
            Assert.False(result.ChainValid);
            Assert.NotNull(result.PolicyErrors);
        }
        finally
        {
            listener.Stop();
        }
    }
}
