using System.ComponentModel;
using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using SentinelAI.Contracts.EndpointTelemetry;

namespace SentinelAI.WindowsMaintenance;

/// <summary>Late-bound OLE automation, so WMI and the Windows Update Agent need no interop package or type library.</summary>
[SupportedOSPlatform("windows")]
internal static class ComAutomation
{
    public static object Create(string progId)
    {
        var type = Type.GetTypeFromProgID(progId, throwOnError: false) ??
                   throw new PlatformNotSupportedException($"{progId} is not registered.");
        return Activator.CreateInstance(type) ?? throw new PlatformNotSupportedException($"{progId} could not be created.");
    }

    public static object? Get(object target, string name, params object?[] arguments) =>
        Normalize(target.GetType().InvokeMember(name, BindingFlags.GetProperty, null, target, arguments,
            CultureInfo.InvariantCulture));

    public static object? Call(object target, string name, params object?[] arguments) =>
        Normalize(target.GetType().InvokeMember(name, BindingFlags.InvokeMethod, null, target, arguments,
            CultureInfo.InvariantCulture));

    public static void Set(object target, string name, object value) =>
        target.GetType().InvokeMember(name, BindingFlags.SetProperty, null, target, [value], CultureInfo.InvariantCulture);

    public static void Release(object? value)
    {
        if (value is not null && Marshal.IsComObject(value))
        {
            Marshal.ReleaseComObject(value);
        }
    }

    private static object? Normalize(object? value) => value is DBNull ? null : value;
}

public static class WindowsSourceAvailability
{
    /// <summary>Classifies a failed read; access failures are never reported as absent or safe.</summary>
    public static string Classify(Exception exception)
    {
        if (exception is TargetInvocationException { InnerException: { } inner }) exception = inner;
        return exception switch
        {
            UnauthorizedAccessException or System.Security.SecurityException => TelemetryAvailability.AccessDenied,
            PlatformNotSupportedException or DllNotFoundException or EntryPointNotFoundException =>
                TelemetryAvailability.Unsupported,
            COMException com => com.HResult switch
            {
                // E_ACCESSDENIED, WBEM_E_ACCESS_DENIED
                unchecked((int)0x80070005) or unchecked((int)0x80041003) => TelemetryAvailability.AccessDenied,
                // REGDB_E_CLASSNOTREG, WBEM_E_INVALID_NAMESPACE, WBEM_E_INVALID_CLASS, WBEM_E_NOT_SUPPORTED
                unchecked((int)0x80040154) or unchecked((int)0x8004100E) or unchecked((int)0x80041010) or
                    unchecked((int)0x8004100C) => TelemetryAvailability.Unsupported,
                _ => TelemetryAvailability.Unavailable
            },
            Win32Exception { NativeErrorCode: 5 } => TelemetryAvailability.AccessDenied,
            _ => TelemetryAvailability.Unavailable
        };
    }
}
