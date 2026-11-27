using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace NetDx.Discovery;

public sealed record SnmpInterfaceInfo(string Name, string? MacAddress, IReadOnlyList<string> Addresses);

public sealed record SnmpAvailabilityResult(
    IReadOnlyList<string> Versions,
    string Status,
    string? SystemDescription,
    bool V2Checked,
    bool V3Checked,
    bool V2CredentialAvailable,
    IReadOnlyList<SnmpInterfaceInfo> Interfaces,
    bool InterfaceTableTruncated,
    bool V3AuthPrivCredentialAvailable,
    bool V3AuthPrivAttempted,
    bool V3AuthPrivAuthenticated);

/// <summary>Read-only SNMPv2c/v3 discovery and bounded SNMPv2c IF-MIB/IP-MIB reads.</summary>
public sealed class SnmpAvailabilityProbe
{
    private const string SystemDescriptionOid = "1.3.6.1.2.1.1.1.0";
    private const string IpAddressIfIndexRoot = "1.3.6.1.2.1.4.20.1.2";
    private const string InterfaceDescriptionRoot = "1.3.6.1.2.1.2.2.1.2";
    private const string InterfacePhysicalAddressRoot = "1.3.6.1.2.1.2.2.1.6";
    private const int MaximumInterfaces = 32;
    private static int _requestId;
    private readonly string? _v2Community;
    private readonly string? _v3SecurityName;
    private readonly string? _v3AuthPassphrase;
    private readonly string? _v3PrivacyPassphrase;

    public SnmpAvailabilityProbe(string? v2CredentialTarget = null, string? v3AuthCredentialTarget = null,
        string? v3PrivacyCredentialTarget = null)
    {
        if (!OperatingSystem.IsWindows()) return;
        if (!string.IsNullOrWhiteSpace(v2CredentialTarget))
        {
            try { _v2Community = WindowsCredentialManager.ReadGeneric(v2CredentialTarget)?.Password; }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or PlatformNotSupportedException) { }
        }
        if (!string.IsNullOrWhiteSpace(v3AuthCredentialTarget))
        {
            try
            {
                var auth = WindowsCredentialManager.ReadGeneric(v3AuthCredentialTarget);
                _v3SecurityName = auth?.UserName;
                _v3AuthPassphrase = auth?.Password;
            }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or PlatformNotSupportedException) { }
        }
        if (!string.IsNullOrWhiteSpace(v3PrivacyCredentialTarget))
        {
            try { _v3PrivacyPassphrase = WindowsCredentialManager.ReadGeneric(v3PrivacyCredentialTarget)?.Password; }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or PlatformNotSupportedException) { }
        }
    }

    public async Task<SnmpAvailabilityResult> DetectAsync(IPAddress address, TimeSpan timeout, Func<bool> reserveAttempt,
        CancellationToken cancellationToken = default)
    {
        var versions = new List<string>();
        string? systemDescription = null;
        var v2Checked = false;
        var v3Checked = false;
        var interfaceTableTruncated = false;
        var v3AuthPrivAttempted = false;
        var v3AuthPrivAuthenticated = false;
        IReadOnlyList<SnmpInterfaceInfo> interfaces = [];

        if (!string.IsNullOrEmpty(_v2Community) && reserveAttempt())
        {
            v2Checked = true;
            try
            {
                var response = await TrySendAsync(address, BuildV2Request(_v2Community, [SystemDescriptionOid]), timeout, cancellationToken).ConfigureAwait(false);
                if (response is not null && TryParseV2Response(response, _v2Community, out var bindings))
                {
                    versions.Add("SNMPv2");
                    systemDescription = GetOctetString(bindings, SystemDescriptionOid);
                    var interfaceTable = await ReadInterfacesAsync(address, _v2Community, timeout, reserveAttempt, cancellationToken).ConfigureAwait(false);
                    interfaces = interfaceTable.Interfaces;
                    interfaceTableTruncated = interfaceTable.Truncated;
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        }

        if (reserveAttempt())
        {
            v3Checked = true;
            try
            {
                var discoveryResponse = await TrySendAsync(address, BuildV3DiscoveryRequest(), timeout, cancellationToken).ConfigureAwait(false);
                if (discoveryResponse is not null && TryGetV3Engine(discoveryResponse, out var engine))
                {
                    versions.Add("SNMPv3");
                    if (HasV3AuthPrivCredentials && reserveAttempt())
                    {
                        v3AuthPrivAttempted = true;
                        var request = BuildV3AuthPrivRequest(engine, _v3SecurityName!, _v3AuthPassphrase!, _v3PrivacyPassphrase!, out var authOffset, out var authKey);
                        var authResponse = await TrySendAsync(address, request, timeout, cancellationToken).ConfigureAwait(false);
                        if (authResponse is not null && VerifyV3AuthPrivResponse(authResponse, authKey))
                            v3AuthPrivAuthenticated = true;
                        CryptographicOperations.ZeroMemory(authKey);
                    }
                }
                else if (discoveryResponse is not null && IsV3Response(discoveryResponse))
                {
                    versions.Add("SNMPv3");
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (CryptographicException) { }
        }

        var status = versions.Count == 0 ? "NotAvailable" : string.Join("/", versions.Distinct(StringComparer.OrdinalIgnoreCase));
        return new SnmpAvailabilityResult(versions.Distinct(StringComparer.OrdinalIgnoreCase).ToArray(), status,
            systemDescription, v2Checked, v3Checked, !string.IsNullOrEmpty(_v2Community), interfaces,
            interfaceTableTruncated, HasV3AuthPrivCredentials, v3AuthPrivAttempted, v3AuthPrivAuthenticated);
    }

    private bool HasV3AuthPrivCredentials
        => !string.IsNullOrWhiteSpace(_v3SecurityName) && _v3AuthPassphrase?.Length >= 8 && _v3PrivacyPassphrase?.Length >= 8;

    private static async Task<(IReadOnlyList<SnmpInterfaceInfo> Interfaces, bool Truncated)> ReadInterfacesAsync(IPAddress address,
        string community, TimeSpan timeout, Func<bool> reserveAttempt, CancellationToken cancellationToken)
    {
        var rows = new List<(string Address, int IfIndex)>();
        var cursor = IpAddressIfIndexRoot;
        var truncated = false;
        for (var row = 0; row <= MaximumInterfaces; row++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!reserveAttempt()) break;
            var response = await TrySendAsync(address, BuildV2Request(community, [cursor], getNext: true), timeout, cancellationToken).ConfigureAwait(false);
            if (response is null || !TryParseV2Response(response, community, out var bindings) || bindings.Count == 0) break;
            var binding = bindings[0];
            var prefix = IpAddressIfIndexRoot + ".";
            if (!binding.Oid.StartsWith(prefix, StringComparison.Ordinal)) break;
            cursor = binding.Oid;
            var ipText = binding.Oid[prefix.Length..];
            if (!IPAddress.TryParse(ipText, out var parsed) || parsed.AddressFamily != AddressFamily.InterNetwork
                || binding.ValueTag != 0x02 || !TryReadIntegerValue(binding.Value, out var ifIndex)) continue;
            if (rows.Count == MaximumInterfaces) { truncated = true; break; }
            rows.Add((parsed.ToString(), ifIndex));
        }

        var result = new List<SnmpInterfaceInfo>();
        foreach (var group in rows.GroupBy(row => row.IfIndex).Take(MaximumInterfaces))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var descriptionOid = InterfaceDescriptionRoot + "." + group.Key;
            var physicalAddressOid = InterfacePhysicalAddressRoot + "." + group.Key;
            string? name = null;
            string? mac = null;
            if (reserveAttempt())
            {
                var response = await TrySendAsync(address, BuildV2Request(community, [descriptionOid, physicalAddressOid]), timeout, cancellationToken).ConfigureAwait(false);
                if (response is not null && TryParseV2Response(response, community, out var bindings))
                {
                    name = GetOctetString(bindings, descriptionOid);
                    var physical = bindings.FirstOrDefault(binding => binding.Oid == physicalAddressOid);
                    if (physical is not null && physical.ValueTag == 0x04 && physical.Value.Length is 6 or 8)
                        mac = string.Join('-', physical.Value.Select(value => value.ToString("X2", System.Globalization.CultureInfo.InvariantCulture)));
                }
            }
            result.Add(new SnmpInterfaceInfo(name ?? "ifIndex " + group.Key, mac,
                group.Select(row => row.Address).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(value => value, StringComparer.OrdinalIgnoreCase).ToArray()));
        }
        return (result, truncated);
    }

    private static byte[] BuildV2Request(string community, IReadOnlyList<string> oids, bool getNext = false)
    {
        var requestId = Interlocked.Increment(ref _requestId);
        var bindings = Tlv(0x30, Concat(oids.Select(oid => Tlv(0x30, Concat(Tlv(0x06, EncodeOid(oid)), Tlv(0x05, [])))).ToArray()));
        var pdu = Tlv(getNext ? (byte)0xA1 : (byte)0xA0,
            Concat(EncodeInteger(requestId), EncodeInteger(0), EncodeInteger(0), bindings));
        return Tlv(0x30, Concat(EncodeInteger(1), Tlv(0x04, Encoding.UTF8.GetBytes(community)), pdu));
    }

    private static async Task<byte[]?> TrySendAsync(IPAddress address, byte[] request, TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        using var client = new UdpClient(address.AddressFamily);
        client.Connect(address, 161);
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(timeout);
        try
        {
            await client.SendAsync(request, timeoutCts.Token).ConfigureAwait(false);
            var response = await client.ReceiveAsync(timeoutCts.Token).ConfigureAwait(false);
            return response.Buffer;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { return null; }
        catch (SocketException) { return null; }
    }

    private static byte[] BuildV3DiscoveryRequest()
    {
        var requestId = Interlocked.Increment(ref _requestId);
        var pduVariable = Tlv(0x30, Concat(Tlv(0x06, EncodeOid(SystemDescriptionOid)), Tlv(0x05, [])));
        var pdu = Tlv(0xA0, Concat(EncodeInteger(requestId), EncodeInteger(0), EncodeInteger(0), Tlv(0x30, pduVariable)));
        var header = Tlv(0x30, Concat(EncodeInteger(requestId), EncodeInteger(65507), Tlv(0x04, [0x04]), EncodeInteger(3)));
        var usm = Tlv(0x30, Concat(Tlv(0x04, []), EncodeInteger(0), EncodeInteger(0),
            Tlv(0x04, []), Tlv(0x04, []), Tlv(0x04, [])));
        var scopedPdu = Tlv(0x30, Concat(Tlv(0x04, []), Tlv(0x04, []), pdu));
        return Tlv(0x30, Concat(EncodeInteger(3), header, Tlv(0x04, usm), scopedPdu));
    }

    private static bool TryGetV3Engine(byte[] response, out V3Engine engine)
    {
        engine = default;
        var offset = 0;
        if (!TryReadTlv(response, ref offset, out var outerTag, out var outer) || outerTag != 0x30) return false;
        var cursor = 0;
        if (!TryReadInteger(outer, ref cursor, out var version) || version != 3) return false;
        if (!TryReadTlv(outer, ref cursor, out var headerTag, out _) || headerTag != 0x30) return false;
        if (!TryReadTlv(outer, ref cursor, out var securityTag, out var security) || securityTag != 0x04) return false;
        var secOffset = 0;
        if (!TryReadTlv(security, ref secOffset, out var usmTag, out var usm) || usmTag != 0x30) return false;
        var usmOffset = 0;
        if (!TryReadTlv(usm, ref usmOffset, out var engineTag, out var engineId) || engineTag != 0x04 || engineId.Length == 0) return false;
        if (!TryReadInteger(usm, ref usmOffset, out var boots) || !TryReadInteger(usm, ref usmOffset, out var time)) return false;
        engine = new V3Engine(engineId.ToArray(), boots, time);
        return true;
    }

    private static byte[] BuildV3AuthPrivRequest(V3Engine engine, string userName, string authPassphrase,
        string privacyPassphrase, out int authValueOffset, out byte[] localizedAuthKey)
    {
        localizedAuthKey = LocalizeKey(authPassphrase, engine.EngineId);
        var localizedPrivacyKey = LocalizeKey(privacyPassphrase, engine.EngineId);
        var salt = RandomNumberGenerator.GetBytes(8);
        var engineIdField = Tlv(0x04, engine.EngineId);
        var bootsField = EncodeInteger(engine.EngineBoots);
        var timeField = EncodeInteger(Math.Max(0, engine.EngineTime + 1));
        var userField = Tlv(0x04, Encoding.UTF8.GetBytes(userName));
        var authField = Tlv(0x04, new byte[12]);
        var privacyField = Tlv(0x04, salt);
        var usmContent = Concat(engineIdField, bootsField, timeField, userField, authField, privacyField);
        var usmSequence = Tlv(0x30, usmContent);
        var securityParameters = Tlv(0x04, usmSequence);

        var requestId = Interlocked.Increment(ref _requestId);
        var variable = Tlv(0x30, Concat(Tlv(0x06, EncodeOid(SystemDescriptionOid)), Tlv(0x05, [])));
        var pdu = Tlv(0xA0, Concat(EncodeInteger(requestId), EncodeInteger(0), EncodeInteger(0), Tlv(0x30, variable)));
        var scopedPdu = Tlv(0x30, Concat(Tlv(0x04, engine.EngineId), Tlv(0x04, []), pdu));
        var iv = BuildAesIv(engine.EngineBoots, Math.Max(0, engine.EngineTime + 1), salt);
        var encryptedData = Tlv(0x04, EncryptAesCfb128(localizedPrivacyKey.AsSpan(0, 16).ToArray(), iv, scopedPdu));
        var header = Tlv(0x30, Concat(EncodeInteger(requestId), EncodeInteger(65507), Tlv(0x04, [0x07]), EncodeInteger(3)));
        var version = EncodeInteger(3);
        var messageContent = Concat(version, header, securityParameters, encryptedData);
        var message = Tlv(0x30, messageContent);
        authValueOffset = HeaderLength(messageContent.Length) + version.Length + header.Length
            + HeaderLength(usmSequence.Length) + HeaderLength(usmContent.Length)
            + engineIdField.Length + bootsField.Length + timeField.Length + userField.Length + HeaderLength(12);
        var authDigest = HMACSHA1.HashData(localizedAuthKey, message);
        Array.Copy(authDigest, 0, message, authValueOffset, 12);
        CryptographicOperations.ZeroMemory(localizedPrivacyKey);
        return message;
    }

    private static bool VerifyV3AuthPrivResponse(byte[] response, byte[] authKey)
    {
        var outerOffset = 0;
        if (!TryReadTlv(response, ref outerOffset, out var outerTag, out var outer) || outerTag != 0x30) return false;
        var contentStart = response.Length - outer.Length;
        var cursor = 0;
        if (!TryReadInteger(outer, ref cursor, out var version) || version != 3) return false;
        if (!TryReadTlv(outer, ref cursor, out var headerTag, out var header) || headerTag != 0x30) return false;
        var headerOffset = 0;
        if (!TryReadInteger(header, ref headerOffset, out _) || !TryReadInteger(header, ref headerOffset, out _)
            || !TryReadTlv(header, ref headerOffset, out var flagsTag, out var flags) || flagsTag != 0x04 || flags.Length == 0
            || (flags[0] & 0x03) != 0x03 || !TryReadInteger(header, ref headerOffset, out _)) return false;

        var securityFieldStart = cursor;
        if (!TryReadTlv(outer, ref cursor, out var securityTag, out var security) || securityTag != 0x04) return false;
        var securityOffset = 0;
        if (!TryReadTlv(security, ref securityOffset, out var usmTag, out var usm) || usmTag != 0x30) return false;
        var usmOffset = 0;
        if (!TryReadTlv(usm, ref usmOffset, out var engineTag, out _) || engineTag != 0x04
            || !TryReadInteger(usm, ref usmOffset, out _) || !TryReadInteger(usm, ref usmOffset, out _)
            || !TryReadTlv(usm, ref usmOffset, out var userTag, out _) || userTag != 0x04) return false;
        var authFieldStart = usmOffset;
        if (!TryReadTlv(usm, ref usmOffset, out var authTag, out var authBytes) || authTag != 0x04 || authBytes.Length != 12) return false;
        if (!TryReadTlv(usm, ref usmOffset, out var privacyTag, out var privacyBytes) || privacyTag != 0x04 || privacyBytes.Length != 8) return false;
        if (!TryReadTlv(outer, ref cursor, out var dataTag, out _) || dataTag != 0x04) return false;

        var authOffset = contentStart + securityFieldStart + HeaderLength(security.Length)
            + HeaderLength(usm.Length) + authFieldStart + HeaderLength(authBytes.Length);
        if (authOffset < 0 || authOffset + authBytes.Length > response.Length) return false;
        var candidate = response.ToArray();
        Array.Clear(candidate, authOffset, authBytes.Length);
        var expected = HMACSHA1.HashData(authKey, candidate);
        return CryptographicOperations.FixedTimeEquals(expected.AsSpan(0, 12), authBytes);
    }

    private static byte[] LocalizeKey(string passphrase, byte[] engineId)
    {
        if (passphrase.Length < 8) throw new CryptographicException("SNMPv3 passphrases must contain at least 8 characters.");
        var password = Encoding.UTF8.GetBytes(passphrase);
        var material = new byte[1_048_576];
        for (var index = 0; index < material.Length; index++) material[index] = password[index % password.Length];
        var ku = SHA1.HashData(material);
        return SHA1.HashData(Concat(ku, engineId, ku));
    }

    private static byte[] BuildAesIv(int boots, int time, byte[] salt)
    {
        var iv = new byte[16];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(iv.AsSpan(0, 4), (uint)Math.Max(0, boots));
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(iv.AsSpan(4, 4), (uint)Math.Max(0, time));
        salt.CopyTo(iv, 8);
        return iv;
    }

    private static byte[] EncryptAesCfb128(byte[] key, byte[] iv, byte[] plaintext)
    {
        using var aes = Aes.Create();
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        aes.Key = key;
        using var encryptor = aes.CreateEncryptor();
        var state = iv.ToArray();
        var output = new byte[plaintext.Length];
        var stream = new byte[16];
        for (var offset = 0; offset < plaintext.Length; offset += 16)
        {
            encryptor.TransformBlock(state, 0, 16, stream, 0);
            var count = Math.Min(16, plaintext.Length - offset);
            for (var index = 0; index < count; index++) output[offset + index] = (byte)(plaintext[offset + index] ^ stream[index]);
            if (count == 16) Array.Copy(output, offset, state, 0, 16);
        }
        return output;
    }

    private static int HeaderLength(int valueLength) => 1 + EncodeLength(valueLength).Length;

    private static bool TryParseV2Response(byte[] response, string community, out IReadOnlyList<SnmpVarBind> bindings)
    {
        bindings = [];
        var offset = 0;
        if (!TryReadTlv(response, ref offset, out var outerTag, out var outer) || outerTag != 0x30) return false;
        var cursor = 0;
        if (!TryReadInteger(outer, ref cursor, out var version) || version != 1) return false;
        if (!TryReadTlv(outer, ref cursor, out var communityTag, out var communityBytes) || communityTag != 0x04
            || !communityBytes.SequenceEqual(Encoding.UTF8.GetBytes(community))) return false;
        if (!TryReadTlv(outer, ref cursor, out var pduTag, out var pdu) || pduTag != 0xA2) return false;
        var pduOffset = 0;
        if (!TryReadInteger(pdu, ref pduOffset, out _) || !TryReadInteger(pdu, ref pduOffset, out var errorStatus) || errorStatus != 0) return false;
        if (!TryReadInteger(pdu, ref pduOffset, out _)) return false;
        if (!TryReadTlv(pdu, ref pduOffset, out var bindingsTag, out var bindingList) || bindingsTag != 0x30) return false;
        var result = new List<SnmpVarBind>();
        var listOffset = 0;
        while (listOffset < bindingList.Length)
        {
            if (!TryReadTlv(bindingList, ref listOffset, out var bindingTag, out var binding) || bindingTag != 0x30) return false;
            var bindingOffset = 0;
            if (!TryReadTlv(binding, ref bindingOffset, out var oidTag, out var oidBytes) || oidTag != 0x06
                || !TryReadTlv(binding, ref bindingOffset, out var valueTag, out var value)) return false;
            result.Add(new SnmpVarBind(DecodeOid(oidBytes), valueTag, value.ToArray()));
        }
        bindings = result;
        return result.Count > 0;
    }

    private static string? GetOctetString(IReadOnlyList<SnmpVarBind> bindings, string oid)
    {
        var binding = bindings.FirstOrDefault(item => item.Oid.Equals(oid, StringComparison.Ordinal));
        return binding is not null && binding.ValueTag == 0x04 ? Encoding.UTF8.GetString(binding.Value) : null;
    }

    private static bool TryReadIntegerValue(byte[] bytes, out int value)
    {
        value = 0;
        if (bytes.Length is 0 or > 4) return false;
        foreach (var item in bytes) value = unchecked((value << 8) | item);
        return value >= 0;
    }

    private static bool IsV3Response(byte[] response)
    {
        var offset = 0;
        if (!TryReadTlv(response, ref offset, out var outerTag, out var outer) || outerTag != 0x30) return false;
        var cursor = 0;
        if (!TryReadInteger(outer, ref cursor, out var version) || version != 3) return false;
        return TryReadTlv(outer, ref cursor, out var headerTag, out _) && headerTag == 0x30
            && TryReadTlv(outer, ref cursor, out var securityTag, out _) && securityTag == 0x04
            && TryReadTlv(outer, ref cursor, out var dataTag, out _) && dataTag is 0x30 or 0x04;
    }

    private readonly record struct V3Engine(byte[] EngineId, int EngineBoots, int EngineTime);
    private sealed record SnmpVarBind(string Oid, byte ValueTag, byte[] Value);

    private static byte[] EncodeOid(string text)
    {
        var arcs = text.Split('.').Select(value => uint.Parse(value, System.Globalization.CultureInfo.InvariantCulture)).ToArray();
        if (arcs.Length < 2 || arcs[0] > 2 || (arcs[0] < 2 && arcs[1] > 39)) throw new ArgumentException("Invalid OID.", nameof(text));
        var bytes = new List<byte>();
        AppendBase128(bytes, arcs[0] * 40 + arcs[1]);
        for (var index = 2; index < arcs.Length; index++) AppendBase128(bytes, arcs[index]);
        return bytes.ToArray();
    }

    private static string DecodeOid(ReadOnlySpan<byte> bytes)
    {
        var values = new List<uint>();
        uint value = 0;
        foreach (var current in bytes)
        {
            value = checked((value << 7) | (uint)(current & 0x7F));
            if ((current & 0x80) == 0) { values.Add(value); value = 0; }
        }
        if (values.Count == 0) return string.Empty;
        var first = values[0];
        var arc0 = first < 40 ? 0u : first < 80 ? 1u : 2u;
        var arcs = new List<uint> { arc0, first - arc0 * 40 };
        arcs.AddRange(values.Skip(1));
        return string.Join('.', arcs);
    }

    private static void AppendBase128(ICollection<byte> bytes, uint value)
    {
        Span<byte> scratch = stackalloc byte[5];
        var index = scratch.Length;
        scratch[--index] = (byte)(value & 0x7F);
        value >>= 7;
        while (value > 0)
        {
            scratch[--index] = (byte)((value & 0x7F) | 0x80);
            value >>= 7;
        }
        for (; index < scratch.Length; index++) bytes.Add(scratch[index]);
    }

    private static byte[] EncodeInteger(int value)
    {
        var bytes = BitConverter.GetBytes(value);
        if (BitConverter.IsLittleEndian) Array.Reverse(bytes);
        var start = 0;
        while (start < bytes.Length - 1 && bytes[start] == 0 && (bytes[start + 1] & 0x80) == 0) start++;
        var significant = bytes[start..];
        if ((significant[0] & 0x80) != 0) significant = [0, .. significant];
        return Tlv(0x02, significant);
    }

    private static byte[] Tlv(byte tag, byte[] value) => Concat([tag], EncodeLength(value.Length), value);

    private static byte[] EncodeLength(int length)
    {
        if (length < 128) return [(byte)length];
        Span<byte> bytes = stackalloc byte[4];
        var index = bytes.Length;
        var remaining = length;
        while (remaining > 0) { bytes[--index] = (byte)remaining; remaining >>= 8; }
        var count = bytes.Length - index;
        return [.. new byte[] { (byte)(0x80 | count) }, .. bytes[index..].ToArray()];
    }

    private static byte[] Concat(params byte[][] values)
    {
        var length = values.Sum(value => value.Length);
        var output = new byte[length];
        var offset = 0;
        foreach (var value in values) { value.CopyTo(output, offset); offset += value.Length; }
        return output;
    }

    private static bool TryReadInteger(ReadOnlySpan<byte> data, ref int offset, out int value)
    {
        value = 0;
        if (!TryReadTlv(data, ref offset, out var tag, out var bytes) || tag != 0x02 || bytes.Length is 0 or > 4) return false;
        var number = 0;
        foreach (var item in bytes) number = unchecked((number << 8) | item);
        value = number;
        return true;
    }

    private static bool TryReadTlv(ReadOnlySpan<byte> data, ref int offset, out byte tag, out ReadOnlySpan<byte> value)
    {
        tag = 0;
        value = default;
        if (offset + 2 > data.Length) return false;
        tag = data[offset++];
        var firstLength = data[offset++];
        int length;
        if ((firstLength & 0x80) == 0) length = firstLength;
        else
        {
            var count = firstLength & 0x7F;
            if (count is 0 or > 4 || offset + count > data.Length) return false;
            length = 0;
            for (var index = 0; index < count; index++) length = checked((length << 8) | data[offset++]);
        }
        if (length < 0 || offset + length > data.Length) return false;
        value = data.Slice(offset, length);
        offset += length;
        return true;
    }
}
