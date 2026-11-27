using System.ComponentModel;
using System.Runtime.InteropServices;

namespace NetDx.Discovery;

public sealed record StoredWindowsCredential(string UserName, string Password);

/// <summary>Read-only access to a Generic Credential saved by the Windows user.</summary>
public static class WindowsCredentialManager
{
    private const uint GenericCredentialType = 1;

    public static StoredWindowsCredential? ReadGeneric(string targetName)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        if (string.IsNullOrWhiteSpace(targetName)) throw new ArgumentException("Credential target is required.", nameof(targetName));

        if (!CredRead(targetName, GenericCredentialType, 0, out var credentialPointer))
        {
            var error = Marshal.GetLastWin32Error();
            if (error == 1168) return null; // ERROR_NOT_FOUND
            throw new Win32Exception(error, "Could not read the requested Windows Credential Manager entry.");
        }

        try
        {
            var credential = Marshal.PtrToStructure<NativeCredential>(credentialPointer);
            var userName = Marshal.PtrToStringUni(credential.UserName) ?? string.Empty;
            if (credential.CredentialBlobSize == 0 || credential.CredentialBlob == IntPtr.Zero)
                return new StoredWindowsCredential(userName, string.Empty);

            // Toolbox-NetDx credentials are provisioned as a Generic Credential whose blob
            // is UTF-16 password text. The secret is never copied to logs or argv.
            var password = Marshal.PtrToStringUni(credential.CredentialBlob,
                checked((int)credential.CredentialBlobSize / sizeof(char))) ?? string.Empty;
            return new StoredWindowsCredential(userName, password);
        }
        finally
        {
            CredFree(credentialPointer);
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NativeCredential
    {
        public uint Flags;
        public uint Type;
        public IntPtr TargetName;
        public IntPtr Comment;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
        public uint CredentialBlobSize;
        public IntPtr CredentialBlob;
        public uint Persist;
        public uint AttributeCount;
        public IntPtr Attributes;
        public IntPtr TargetAlias;
        public IntPtr UserName;
    }

    [DllImport("Advapi32.dll", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CredRead(string target, uint type, uint flags, out IntPtr credential);

    [DllImport("Advapi32.dll", SetLastError = false)]
    private static extern void CredFree(IntPtr credential);
}
