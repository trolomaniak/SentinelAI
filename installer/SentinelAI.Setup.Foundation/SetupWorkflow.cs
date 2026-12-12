using System.Text.Json;
using SentinelAI.Contracts.OperatorAccess;
using SentinelAI.Desktop.Foundation;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Setup.Foundation;

public interface ISetupWorker
{
    /// <summary>An empty fingerprint prepares a local-only Core; otherwise the central role with that certificate.</summary>
    Task PrepareCoreAsync(string localNetworkCertificateSha256, CancellationToken token);
    Task StartCoreAsync(CancellationToken token);
    Task CompleteAsync(ReadOnlyMemory<char> enrollmentToken, CancellationToken token);
}

/// <summary>Core's own TLS certificate for Agents on the local network, created at install time.</summary>
public interface ISetupLocalNetworkCertificate
{
    /// <summary>Creates the certificate and its protected key; returns the uppercase SHA-256 Agents pin.</summary>
    string Create();
    void Remove(string sha256);
}

public interface ISetupEnrollmentIssuer
{
    Task<string> IssueAsync(string username, ReadOnlyMemory<char> password, CancellationToken token);
}

public enum SetupInstallationKind { Fresh, Installed, Retained, Foreign, RecoveryPending }
public sealed record SetupInstallation(SetupInstallationKind Kind, string? Version = null);
public enum SetupLifecycleAction { Repair, Upgrade, Uninstall }
public sealed record SetupLifecycleResult(bool Success, bool RolledBack = false, string? FailureCode = null);

/// <summary>MVP-7: the full Setup's documented exit codes for its unattended "/upgrade /quiet".</summary>
public enum SetupUpgradeExitCode { Upgraded = 0, Failed = 1, InvalidArguments = 2, NotApplicable = 13, DesktopRunning = 14, RolledBack = 15, RecoveryRequired = 16 }

public interface ISetupLifecycleBackend
{
    Task<SetupInstallation> InspectAsync(CancellationToken token);
    Task<SetupLifecycleResult> ExecuteAsync(SetupLifecycleAction action, bool preserveData, CancellationToken token);
}

public static class SetupWorkflow
{
    public static int CompareVersions(string candidate, string installed)
    {
        if (!TryVersion(candidate, out var next) || !TryVersion(installed, out var current))
            throw new InvalidDataException("Unsupported setup version.");
        for (var index = 0; index < 3; index++)
            if (next[index] != current[index]) return next[index].CompareTo(current[index]);
        return 0;
    }

    public static IReadOnlyList<SetupLifecycleAction> AllowedLifecycleActions(SetupInstallation installation, string candidateVersion)
    {
        if (installation.Kind == SetupInstallationKind.RecoveryPending) return [SetupLifecycleAction.Repair];
        if (installation.Kind is not (SetupInstallationKind.Installed or SetupInstallationKind.Retained) || installation.Version is null)
            return [];
        var comparison = CompareVersions(candidateVersion, installation.Version);
        return comparison switch
        {
            0 => [SetupLifecycleAction.Repair, SetupLifecycleAction.Uninstall],
            > 0 => [SetupLifecycleAction.Upgrade, SetupLifecycleAction.Uninstall],
            _ => [SetupLifecycleAction.Uninstall]
        };
    }

    public static bool CanExecuteLifecycle(SetupInstallation installation, string candidateVersion, SetupLifecycleAction action,
        bool preserveData, string removalConfirmation) =>
        AllowedLifecycleActions(installation, candidateVersion).Contains(action) &&
        (action == SetupLifecycleAction.Uninstall ? preserveData || removalConfirmation == "DELETE" : preserveData);

    public static async Task<SetupLifecycleResult> ExecuteLifecycleAsync(ISetupLifecycleBackend backend, SetupInstallation installation,
        string candidateVersion, SetupLifecycleAction action, bool preserveData, string removalConfirmation, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!CanExecuteLifecycle(installation, candidateVersion, action, preserveData, removalConfirmation))
            throw new InvalidDataException("Installation operation unavailable.");
        var result = await backend.ExecuteAsync(action, preserveData, token).ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        return result;
    }

    /// <summary>
    /// The unattended upgrade: only an owned, healthy installation older than this Setup is upgraded, with all data
    /// kept; anything else (a fresh computer, retained data, an equal or newer version) changes nothing.
    /// </summary>
    public static async Task<SetupUpgradeExitCode> RunQuietUpgradeAsync(ISetupLifecycleBackend backend, string candidateVersion,
        CancellationToken token)
    {
        var installation = await backend.InspectAsync(token).ConfigureAwait(false);
        if (installation.Kind == SetupInstallationKind.RecoveryPending) return SetupUpgradeExitCode.RecoveryRequired;
        if (installation.Kind != SetupInstallationKind.Installed ||
            !AllowedLifecycleActions(installation, candidateVersion).Contains(SetupLifecycleAction.Upgrade))
            return SetupUpgradeExitCode.NotApplicable;
        var result = await ExecuteLifecycleAsync(backend, installation, candidateVersion, SetupLifecycleAction.Upgrade, true, string.Empty, token)
            .ConfigureAwait(false);
        return result switch
        {
            { Success: true } => SetupUpgradeExitCode.Upgraded,
            { FailureCode: "desktop_running" } => SetupUpgradeExitCode.DesktopRunning,
            { FailureCode: "rollback_failed" or "recovery_pending" } => SetupUpgradeExitCode.RecoveryRequired,
            { RolledBack: true } => SetupUpgradeExitCode.RolledBack,
            _ => SetupUpgradeExitCode.Failed
        };
    }

    public static SetupInstallation ParseInstallationState(string marker)
    {
        if (marker.Length > 128) throw new InvalidDataException("Invalid setup state.");
        var fields = marker.Split('|');
        if (fields.Length != 3 || fields[0] != "STATE" ||
            !Enum.TryParse<SetupInstallationKind>(fields[1], ignoreCase: false, out var kind) || !Enum.IsDefined(kind) || fields[1] != kind.ToString() ||
            kind is SetupInstallationKind.Fresh or SetupInstallationKind.Foreign && fields[2].Length != 0 ||
            kind is SetupInstallationKind.Installed or SetupInstallationKind.Retained && !TryVersion(fields[2], out _) ||
            kind == SetupInstallationKind.RecoveryPending && fields[2].Length != 0 && !TryVersion(fields[2], out _))
            throw new InvalidDataException("Invalid setup state.");
        return new(kind, fields[2].Length == 0 ? null : fields[2]);
    }

    internal static bool IsVersion(string? value) => TryVersion(value, out _);

    private static bool TryVersion(string? value, out int[] components)
    {
        components = new int[3];
        if (value is not { Length: >= 5 and <= 17 }) return false;
        var fields = value.Split('.');
        if (fields.Length != 3) return false;
        for (var index = 0; index < 3; index++)
            if (fields[index].Length is <= 0 or > 5 || fields[index].Length > 1 && fields[index][0] == '0' ||
                fields[index].Any(character => character is < '0' or > '9') ||
                !int.TryParse(fields[index], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out components[index]) || components[index] > 65_535) return false;
        return true;
    }

    public static bool ValidCredentials(string username, ReadOnlySpan<char> password, ReadOnlySpan<char> confirmation) =>
        !string.IsNullOrWhiteSpace(username) && username.Trim().Length <= 128 && !username.Any(char.IsControl) &&
        OperatorAccessContract.IsNewPassword(password) &&
        password.SequenceEqual(confirmation);

    public static bool ValidEnrollmentToken(ReadOnlySpan<char> enrollmentToken)
    {
        if (enrollmentToken.Length != 64) return false;
        foreach (var character in enrollmentToken)
            if (character is not (>= '0' and <= '9' or >= 'a' and <= 'f' or >= 'A' and <= 'F')) return false;
        return true;
    }

    public static bool ValidCertificateSha256(string? value) =>
        value is { Length: 64 } && value.All(character => character is >= '0' and <= '9' or >= 'A' and <= 'F');

    /// <param name="localNetwork">Null keeps the installation local-only; otherwise Core also serves Agents on the local network.</param>
    /// <param name="pilotKey">MVP-3: the pilot key Setup verified offline; Core verifies and stores it once it runs.</param>
    /// <returns>False only when Core did not store the pilot key: licensing never stops protection, so the installation
    /// completes and the administrator enters the key in Desktop Settings.</returns>
    public static async Task<bool> InstallAsync(ISetupWorker worker, IAdministratorSetupClient administrator, ISetupEnrollmentIssuer issuer,
        ISetupLocalNetworkCertificate? localNetwork, string username, ReadOnlyMemory<char> password, IProgress<string> progress, CancellationToken token,
        ISetupPilotLicenseClient? pilot = null, string? pilotKey = null)
    {
        if (!ValidCredentials(username, password.Span, password.Span)) throw new InvalidDataException("Invalid setup credentials.");
        if (pilotKey is not null && (pilot is null || !SetupPilotLicense.IsKeyText(pilotKey))) throw new InvalidDataException("Invalid pilot license key.");
        var pilotStored = true;
        token.ThrowIfCancellationRequested();
        var certificate = string.Empty;
        if (localNetwork is not null)
        {
            progress.Report(T("Creating Core's local-network certificate..."));
            certificate = await Task.Run(localNetwork.Create, token).ConfigureAwait(false);
            if (!ValidCertificateSha256(certificate)) throw new InvalidDataException("Core certificate unavailable.");
        }
        try
        {
            token.ThrowIfCancellationRequested();
            progress.Report(T("Preparing Core..."));
            await worker.PrepareCoreAsync(certificate, token).ConfigureAwait(false);
        }
        catch when (certificate.Length != 0)
        {
            // Nothing references a certificate whose Core was not prepared; never leave its key behind.
            try { localNetwork!.Remove(certificate); } catch (Exception) { }
            throw;
        }
        token.ThrowIfCancellationRequested();
        progress.Report(T("Creating the local administrator..."));
        if (await administrator.GetStateAsync(token).ConfigureAwait(false) != AdministratorSetupState.Required)
            throw new InvalidDataException("Local administrator setup unavailable.");
        token.ThrowIfCancellationRequested();
        if (await administrator.InitializeAsync(username.Trim(), password, token).ConfigureAwait(false) != AdministratorSetupResult.Created)
            throw new InvalidDataException("Local administrator setup unavailable.");
        token.ThrowIfCancellationRequested();
        progress.Report(T("Starting Core..."));
        await worker.StartCoreAsync(token).ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        if (pilotKey is not null)
        {
            progress.Report(T("Applying the pilot license key..."));
            try { await pilot!.ApplyAsync(username.Trim(), password, pilotKey, token).ConfigureAwait(false); }
            catch (Exception) when (!token.IsCancellationRequested) { pilotStored = false; }
            token.ThrowIfCancellationRequested();
        }
        progress.Report(T("Enrolling Agent..."));
        var issued = await issuer.IssueAsync(username.Trim(), password, token).ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        if (!ValidEnrollmentToken(issued.AsSpan())) throw new InvalidDataException("Agent enrollment unavailable.");
        var enrollmentToken = issued.ToCharArray();
        try
        {
            token.ThrowIfCancellationRequested();
            progress.Report(T("Installing Windows services and Desktop..."));
            await worker.CompleteAsync(enrollmentToken, token).ConfigureAwait(false);
            token.ThrowIfCancellationRequested();
        }
        finally { Array.Clear(enrollmentToken); }
        return pilotStored;
    }

    /// <summary>Caller owns and wipes the fixed buffer immediately after the private pipe write.</summary>
    public static int WriteWorkerRequest(byte[] buffer, string action, string workDirectory, SetupMetadata metadata,
        ReadOnlySpan<char> enrollmentToken, bool preserveData = true, string localNetworkCertificateSha256 = "")
    {
        if (buffer.Length < 8192 || action is not ("prepare-core" or "start-core" or "complete" or "inspect" or "lifecycle-stop" or "lifecycle-start" or "lifecycle-health" or "lifecycle-context" or "lifecycle-cleanup" or "uninstall" or "lifecycle-reconcile" or "apps-register") || workDirectory.Length is <= 0 or > 260 ||
            metadata.KeyId.Length is <= 0 or > 64 || metadata.Channel is not ("stable" or "pilot" or "beta") || !TryVersion(metadata.Version, out _) ||
            action != "complete" && enrollmentToken.Length != 0 ||
            action == "complete" && !ValidEnrollmentToken(enrollmentToken) || action != "uninstall" && !preserveData ||
            localNetworkCertificateSha256.Length != 0 && (action != "prepare-core" || !ValidCertificateSha256(localNetworkCertificateSha256)))
            throw new InvalidDataException("Invalid setup request.");
        using var stream = new MemoryStream(buffer, 0, 8192, writable: true, publiclyVisible: true);
        stream.SetLength(0);
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject(); writer.WriteString("action", action); writer.WriteString("workDirectory", workDirectory);
            writer.WriteString("keyId", metadata.KeyId); writer.WriteString("channel", metadata.Channel);
            // The existing strict installer JSON grammar accepts strings/objects.
            // A credential-free phase carries an exact empty string, never null.
            writer.WriteString("enrollmentToken", enrollmentToken);
            writer.WriteString("version", metadata.Version); writer.WriteString("preserveData", preserveData ? "true" : "false");
            // Only the public SHA-256 of the certificate the host created; empty for local-only and every other phase.
            writer.WriteString("localNetworkCertificateSha256", localNetworkCertificateSha256);
            writer.WriteEndObject(); writer.Flush();
        }
        if (stream.Length >= 8192) throw new InvalidDataException("Setup request is too large.");
        stream.WriteByte((byte)'\n');
        return checked((int)stream.Length);
    }

    public static string? ProgressFor(string marker) => marker switch
    {
        "PROGRESS|validate" => T("Validating installation files..."),
        "PROGRESS|core" => T("Preparing Core..."),
        "PROGRESS|services" => T("Starting Windows services..."),
        "PROGRESS|network" => T("Allowing Agents on the local network..."),
        "PROGRESS|agent" => T("Installing and enrolling Agent..."),
        "PROGRESS|desktop" => T("Installing Desktop and Updater..."),
        "PROGRESS|shortcut" => T("Creating Start Menu shortcuts..."),
        "PROGRESS|inspect" => T("Checking the installed deployment..."),
        "PROGRESS|replace" => T("Replacing verified program files..."),
        "PROGRESS|health" => T("Verifying installation health..."),
        "PROGRESS|rollback" => T("Restoring the previous working version..."),
        "PROGRESS|uninstall" => T("Removing the owned installation..."),
        "PROGRESS|updater" => T("Installing Updater..."),
        "PROGRESS|apps" => T("Adding the Windows Apps entry..."),
        _ => null
    };
}
