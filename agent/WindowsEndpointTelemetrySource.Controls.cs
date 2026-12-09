using System.ComponentModel;
using System.Runtime.InteropServices;
using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.WindowsControls;

namespace SentinelAI.Agent;

public sealed partial class WindowsEndpointTelemetrySource
{
    private const string AsrIds = "AttackSurfaceReductionRules_Ids";
    private const string AsrActions = "AttackSurfaceReductionRules_Actions";
    private const string SecureBootKey = @"SYSTEM\CurrentControlSet\Control\SecureBoot\State";
    private const string DeviceGuardNamespace = @"root\Microsoft\Windows\DeviceGuard";
    private const string SecurityServicesConfigured = "SecurityServicesConfigured";
    private const string SecurityServicesRunning = "SecurityServicesRunning";
    private const int FirmwareBios = 1;
    private const int FirmwareUefi = 2;

    public AsrTelemetry ReadAsr()
    {
        // Only the paired identifier and action properties. Exclusion paths never enter the collector.
        var rows = WmiQuery.Run(DefenderNamespace, $"SELECT {AsrIds}, {AsrActions} FROM MSFT_MpPreference",
            [AsrIds, AsrActions], maximumRows: 1, packetPrivacy: false);
        return rows.Count == 1
            ? WindowsControlTelemetryNormalizer.Asr(rows[0][AsrIds], rows[0][AsrActions])
            : new AsrTelemetry(TelemetryAvailability.Unavailable);
    }

    public SecureBootTelemetry ReadSecureBoot()
    {
        if (!GetFirmwareType(out var firmware)) throw new Win32Exception(Marshal.GetLastWin32Error());
        if (firmware == FirmwareBios) return new(TelemetryAvailability.Unsupported);
        if (firmware != FirmwareUefi) return new(TelemetryAvailability.Unavailable);

        var enabled = WindowsControlTelemetryNormalizer.SecureBoot(ReadLocalMachineValue(SecureBootKey, "UEFISecureBootEnabled"));
        return new SecureBootTelemetry(TelemetryAvailability.Collected, enabled);
    }

    public TpmTelemetry ReadTpm()
    {
        // TBS returns device version metadata; there is no TPM context, command, secret or key read.
        var info = new TpmDeviceInfo { StructVersion = 2 };
        var result = TbsiGetDeviceInfo((uint)Marshal.SizeOf<TpmDeviceInfo>(), ref info);
        return WindowsControlTelemetryNormalizer.Tpm(result, info.TpmVersion);
    }

    public CredentialGuardTelemetry ReadCredentialGuard()
    {
        var rows = WmiQuery.Run(DeviceGuardNamespace,
            $"SELECT {SecurityServicesConfigured}, {SecurityServicesRunning} FROM Win32_DeviceGuard",
            [SecurityServicesConfigured, SecurityServicesRunning], maximumRows: 1, packetPrivacy: false);
        return rows.Count == 1
            ? new CredentialGuardTelemetry(TelemetryAvailability.Collected,
                WindowsControlTelemetryNormalizer.CredentialGuard(rows[0][SecurityServicesConfigured]),
                WindowsControlTelemetryNormalizer.CredentialGuard(rows[0][SecurityServicesRunning]))
            : new CredentialGuardTelemetry(TelemetryAvailability.Unavailable);
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFirmwareType(out int firmwareType);

    [DllImport("tbs.dll", EntryPoint = "Tbsi_GetDeviceInfo")]
    private static extern uint TbsiGetDeviceInfo(uint size, ref TpmDeviceInfo info);

    [StructLayout(LayoutKind.Sequential)]
    private struct TpmDeviceInfo
    {
        public uint StructVersion;
        public uint TpmVersion;
        public uint ReservedInterfaceType;
        public uint ReservedImplementationRevision;
    }
}
