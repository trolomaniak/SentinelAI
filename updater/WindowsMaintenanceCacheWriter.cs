using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.WindowsMaintenance;
using SentinelAI.WindowsMaintenance;

namespace SentinelAI.Updater;

/// <summary>Collects the two Windows Update observations that require the installed SYSTEM task.</summary>
[SupportedOSPlatform("windows")]
internal static class WindowsMaintenanceCacheWriter
{
    private const string Administrators = "S-1-5-32-544";
    private const string SystemAccount = "S-1-5-18";
    private const string TrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    private const string AgentService = "S-1-5-80-3260565588-2217304288-1438658577-528527895-932542736";
    private const FileSystemRights ChangeRights = FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
        FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
    private const FileSystemRights GenericWriteOrAll = (FileSystemRights)0x50000000;
    private const FileSystemRights ReaderRights = FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize;
    private static readonly TimeSpan CollectionDeadline = TimeSpan.FromSeconds(30);

    internal static async Task CollectAsync(bool central)
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (!identity.IsSystem) throw new UnauthorizedAccessException();

        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (!Path.IsPathFullyQualified(programData) || !Path.IsPathFullyQualified(programFiles))
            throw new InvalidDataException("Windows installation folders are unavailable.");

        var product = central ? "SentinelAI" : "SentinelAI Agent";
        var layout = new AgentUpdateLayout(Path.Combine(programFiles, product), Path.Combine(programData, product));
        var executable = Path.Combine(layout.CodeRoot, "Updater", "SentinelAI.Updater.exe");
        if (!string.Equals(Environment.ProcessPath, executable, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException();
        RejectReparsePoints(executable);
        new WindowsAgentService(layout).AssertOwned();

        var directory = Path.Combine(layout.DataRoot, WindowsMaintenanceContract.SnapshotDirectoryName);
        ValidateDirectory(programData, layout.DataRoot, directory);
        var snapshot = await CollectSnapshotAsync();

        // Check the installed service and cache again after potentially slow Windows calls.
        new WindowsAgentService(layout).AssertOwned();
        ValidateDirectory(programData, layout.DataRoot, directory);
        Publish(directory, snapshot);
    }

    private static async Task<WindowsMaintenanceUpdateSnapshot> CollectSnapshotAsync()
    {
        var collectedUtc = DateTimeOffset.UtcNow;
        var source = new WindowsUpdateCatalogSource();
        var missing = Start(() => source.ReadMissingUpdates(collectedUtc), state => new MissingWindowsUpdates(state));
        var failures = Start(() => source.ReadFailures(collectedUtc), state => new WindowsUpdateFailures(state));
        using var timer = new CancellationTokenSource();
        await Task.WhenAny(Task.WhenAll(missing, failures), Task.Delay(CollectionDeadline, timer.Token));
        await timer.CancelAsync();

        var updates = missing.IsCompletedSuccessfully && WindowsMaintenanceContract.IsValid(missing.Result, collectedUtc)
            ? missing.Result : new MissingWindowsUpdates(TelemetryAvailability.Unavailable);
        var history = failures.IsCompletedSuccessfully && WindowsMaintenanceContract.IsValid(failures.Result, collectedUtc)
            ? failures.Result : new WindowsUpdateFailures(TelemetryAvailability.Unavailable);
        return new WindowsMaintenanceUpdateSnapshot(WindowsMaintenanceContract.CurrentSchemaVersion, collectedUtc, updates, history);
    }

    private static Task<T> Start<T>(Func<T> read, Func<string, T> fail) =>
        Task.Factory.StartNew(() =>
        {
            try { return read(); }
            catch (Exception exception) { return fail(WindowsSourceAvailability.Classify(exception)); }
        }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);

    private static void ValidateDirectory(string programData, string dataRoot, string directory)
    {
        RejectReparsePoints(directory);
        ValidateParent(programData, standardData: true);
        ValidateParent(dataRoot, standardData: false);
        var security = ReadDirectorySecurity(directory);
        if (!security.AreAccessRulesProtected || security.GetOwner(typeof(SecurityIdentifier))?.Value is not (Administrators or SystemAccount))
            throw new InvalidDataException("The Windows maintenance directory has unexpected ownership or inheritance.");

        var administrator = false;
        var system = false;
        var agent = false;
        foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.IsInherited || rule.AccessControlType != AccessControlType.Allow ||
                rule.PropagationFlags != PropagationFlags.None || (rule.InheritanceFlags & InheritanceFlags.ObjectInherit) == 0)
                throw new InvalidDataException("The Windows maintenance directory has an unexpected access rule.");

            var rights = rule.FileSystemRights;
            switch (rule.IdentityReference.Value)
            {
                case Administrators when rights == FileSystemRights.FullControl: administrator = true; break;
                case SystemAccount when rights == FileSystemRights.FullControl: system = true; break;
                case AgentService when (rights & ~ReaderRights) == 0 && (rights & FileSystemRights.ReadData) != 0:
                    agent = true;
                    break;
                default: throw new InvalidDataException("The Windows maintenance directory grants unexpected access.");
            }
        }
        if (!administrator || !system || !agent)
            throw new InvalidDataException("The Windows maintenance directory is missing required access.");
    }

    private static void ValidateParent(string directory, bool standardData)
    {
        var security = ReadDirectorySecurity(directory);
        if (security.GetOwner(typeof(SecurityIdentifier))?.Value is not (Administrators or SystemAccount or TrustedInstaller))
            throw new InvalidDataException("An installation directory has an unexpected owner.");

        // Standard ProgramData allows local users to create entries, but the installed product root is protected.
        var unsafeRights = ChangeRights | GenericWriteOrAll;
        if (!standardData) unsafeRights |= FileSystemRights.Write;
        foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType == AccessControlType.Allow && (rule.PropagationFlags & PropagationFlags.InheritOnly) == 0 &&
                (rule.FileSystemRights & unsafeRights) != 0 &&
                rule.IdentityReference.Value is not (Administrators or SystemAccount or TrustedInstaller))
                throw new InvalidDataException("An installation directory has an unexpected writer.");
        }
    }

    private static DirectorySecurity ReadDirectorySecurity(string directory)
    {
        if ((File.GetAttributes(directory) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
            throw new InvalidDataException("A regular Windows maintenance directory is required.");
        return new DirectoryInfo(directory).GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
    }

    private static void RejectReparsePoints(string path)
    {
        for (var current = path; current is not null; current = Path.GetDirectoryName(current))
        {
            if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidDataException("Linked Windows maintenance paths are unsupported.");
        }
    }

    private static void Publish(string directory, WindowsMaintenanceUpdateSnapshot snapshot)
    {
        if (!WindowsMaintenanceContract.IsValidUpdateSnapshot(snapshot))
            throw new InvalidDataException("The Windows maintenance observation is invalid.");
        var bytes = JsonSerializer.SerializeToUtf8Bytes(snapshot, WindowsMaintenanceContract.Json);
        if (bytes.Length > WindowsMaintenanceContract.MaximumRequestBytes)
            throw new InvalidDataException("The Windows maintenance observation exceeds its byte limit.");

        var path = Path.Combine(directory, WindowsMaintenanceContract.SnapshotFileName);
        try
        {
            if ((File.GetAttributes(path) & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
                throw new InvalidDataException("A regular Windows maintenance observation file is required.");
        }
        catch (FileNotFoundException) { }

        var temporary = Path.Combine(directory, $"observation.{Guid.NewGuid():N}.tmp");
        var created = false;
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                created = true;
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }
            File.Move(temporary, path, overwrite: true);
            created = false;
        }
        finally
        {
            if (created) File.Delete(temporary);
        }
    }
}
