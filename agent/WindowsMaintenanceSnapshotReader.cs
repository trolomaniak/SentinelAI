using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using SentinelAI.Contracts.WindowsMaintenance;
using SentinelAI.Hosting;

namespace SentinelAI.Agent;

internal sealed class WindowsMaintenanceSnapshotReader(string path)
{
    public static WindowsMaintenanceSnapshotReader? ForInstallation(AgentOptions options)
    {
        var path = ResolvePath(options.DataDirectory, Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        return path is null ? null : new WindowsMaintenanceSnapshotReader(path);
    }

    internal static string? ResolvePath(string agentDataDirectory, string programData)
    {
        if (!Path.IsPathFullyQualified(programData)) return null;

        var dataDirectory = Path.TrimEndingDirectorySeparator(agentDataDirectory);
        foreach (var product in new[] { "SentinelAI", "SentinelAI Agent" })
        {
            var root = Path.Combine(programData, product);
            if (string.Equals(dataDirectory, Path.Combine(root, "Agent"), StringComparison.OrdinalIgnoreCase))
                return Path.Combine(root, WindowsMaintenanceContract.SnapshotDirectoryName, WindowsMaintenanceContract.SnapshotFileName);
        }

        return null;
    }

    public WindowsMaintenanceUpdateSnapshot? Read()
    {
        try
        {
            PilotHostConfiguration.RejectLinks(path);
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            if (OperatingSystem.IsWindows() &&
                (!GetFileInformationByHandle(stream.SafeFileHandle, out var information) || information.NumberOfLinks != 1 ||
                 (information.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0))
            {
                return null;
            }

            var length = stream.Length;
            if (length is <= 0 or > WindowsMaintenanceContract.MaximumRequestBytes) return null;
            var buffer = new byte[(int)length];
            stream.ReadExactly(buffer);
            if (stream.ReadByte() != -1) return null;

            var snapshot = JsonSerializer.Deserialize<WindowsMaintenanceUpdateSnapshot>(buffer, WindowsMaintenanceContract.Json);
            return WindowsMaintenanceContract.IsValidUpdateSnapshot(snapshot) ? snapshot : null;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or
                                           InvalidOperationException or JsonException)
        {
            return null;
        }
    }

    [DllImport("kernel32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle file, out NativeFileInformation information);

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeFileInformation
    {
        public FileAttributes Attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastAccessTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }
}
