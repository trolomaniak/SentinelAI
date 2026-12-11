using System.Runtime.Versioning;
using System.Text.Json;
using SentinelAI.Agent;
using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.WindowsControls;

internal static class WindowsControlTelemetryTests
{
    private const string Collected = TelemetryAvailability.Collected;
    private const string Unavailable = TelemetryAvailability.Unavailable;
    private const string OtherRule = "c1db55ab-c21a-4637-bb3f-a12568109d35";
    private static readonly DateTimeOffset Anchor = new(2026, 5, 4, 12, 0, 0, TimeSpan.Zero);

    public static async Task RunAsync()
    {
        VerifyAsr();
        VerifyValues();
        await VerifyBoundedCollectionAsync();
        Console.WriteLine("Windows control telemetry tests passed (ASR properties, hardware and Defender normalization, bounded independent sources).");
    }

    internal readonly record struct DefenderReference(string? Version, DateTimeOffset? UpdatedUtc, bool? OutOfDate);

    [SupportedOSPlatform("windows")]
    internal static DefenderReference ReadNativeDefender()
    {
        var snapshot = EndpointTelemetryTests.PowerShellJson("""
            $version = $null; $outOfDate = $null; $updated = $null
            try {
              $defender = Get-MpComputerStatus -ErrorAction Stop
              $version = $defender.AntivirusSignatureVersion
              $outOfDate = $defender.DefenderSignaturesOutOfDate
              if ($defender.AntivirusSignatureLastUpdated -is [datetime]) {
                $updated = $defender.AntivirusSignatureLastUpdated.ToUniversalTime().ToString('o', [Globalization.CultureInfo]::InvariantCulture)
              }
            } catch { }
            [pscustomobject]@{ version = $version; outOfDate = $outOfDate; updated = $updated } | ConvertTo-Json -Compress
            """);
        var time = snapshot.GetProperty("updated");
        return new DefenderReference(snapshot.GetProperty("version").GetString(),
            time.ValueKind == JsonValueKind.String && time.TryGetDateTimeOffset(out var observed) ? observed : null,
            Flag(snapshot, "outOfDate"));
    }

    [SupportedOSPlatform("windows")]
    internal static void VerifyNative(EndpointTelemetryReport report, DefenderReference defenderBefore)
    {
        var controls = report.WindowsControls ?? throw new InvalidOperationException("The production Windows Agent omitted the Windows controls.");
        var selected = string.Join(", ", WindowsControlContract.SelectedAsrRuleIds.Select(id => $"'{id}'"));
        var windows = EndpointTelemetryTests.PowerShellJson($$"""
            $secureBoot = $null; $tpm = $null; $tpmVersion = $null; $configured = $null; $running = $null
            $selected = @({{selected}}); $asr = $null
            try { $secureBoot = Confirm-SecureBootUEFI -ErrorAction Stop } catch { }
            try { $tpm = (Get-Tpm -ErrorAction Stop -WarningAction SilentlyContinue).TpmPresent } catch { }
            try {
              $tpmInformation = Get-CimInstance -Namespace 'root/CIMV2/Security/MicrosoftTpm' -ClassName Win32_Tpm -Property SpecVersion -ErrorAction Stop
              if ($tpmInformation.SpecVersion) { $tpmVersion = ([string]$tpmInformation.SpecVersion).Split(',')[0].Trim() }
            } catch { }
            try {
              $guard = Get-CimInstance -Namespace 'root/Microsoft/Windows/DeviceGuard' -ClassName Win32_DeviceGuard `
                -Property SecurityServicesConfigured,SecurityServicesRunning -ErrorAction Stop
              if ($null -ne $guard.SecurityServicesConfigured -and
                  (0 -notin $guard.SecurityServicesConfigured -or @($guard.SecurityServicesConfigured).Count -eq 1)) {
                $configured = 1 -in $guard.SecurityServicesConfigured
              }
              if ($null -ne $guard.SecurityServicesRunning -and
                  (0 -notin $guard.SecurityServicesRunning -or @($guard.SecurityServicesRunning).Count -eq 1)) {
                $running = 1 -in $guard.SecurityServicesRunning
              }
            } catch { }
            try {
              $settings = Get-CimInstance -Namespace 'root/Microsoft/Windows/Defender' -ClassName MSFT_MpPreference `
                -Property AttackSurfaceReductionRules_Ids,AttackSurfaceReductionRules_Actions -ErrorAction Stop
              $ids = $settings.AttackSurfaceReductionRules_Ids; $actions = $settings.AttackSurfaceReductionRules_Actions
              if ($null -ne $ids -and $null -ne $actions -and $ids.Count -eq $actions.Count -and $ids.Count -le 128) {
                $observed = @{}; $all = @{}
                for ($i = 0; $i -lt $ids.Count; $i++) {
                  $key = ([guid]$ids[$i]).ToString('D')
                  if ([guid]$key -eq [guid]::Empty -or $all.ContainsKey($key)) { throw 'Invalid rule ID.' }
                  $all[$key] = $true
                  if ($key -in $selected) { $observed[$key] = $actions[$i] }
                }
                $asr = $observed
              }
            } catch { }
            [pscustomobject]@{
              secureBoot = $secureBoot; tpm = $tpm; tpmVersion = $tpmVersion; configured = $configured; running = $running; asr = $asr
            } | ConvertTo-Json -Compress
            """);

        if (Flag(windows, "secureBoot") is { } enabled)
            Ensure(controls.SecureBoot == new SecureBootTelemetry(Collected, enabled), "Secure Boot differs from the native firmware check.");
        var tpmPresent = Flag(windows, "tpm");
        if (tpmPresent == true)
            Ensure(controls.Tpm is { Availability: Collected, Present: true }, "TBS did not observe the TPM listed by Windows.");
        else if (tpmPresent == false)
            Ensure(controls.Tpm.Present != true, "TBS claimed a TPM that Windows does not list.");
        if (windows.GetProperty("tpmVersion").GetString() is "1.2" or "2.0" && controls.Tpm.Present == true)
            Ensure(controls.Tpm.Specification == windows.GetProperty("tpmVersion").GetString(), "The TBS TPM version differs from the CIM version.");
        if (Flag(windows, "configured") is { } configured)
            Ensure(controls.CredentialGuard.Configured == configured, "Credential Guard configured state differs from CIM.");
        if (Flag(windows, "running") is { } running)
            Ensure(controls.CredentialGuard.Running == running, "Credential Guard runtime state differs from CIM.");

        var asr = windows.GetProperty("asr");
        if (asr.ValueKind == JsonValueKind.Object)
        {
            Ensure(controls.Asr.Availability == Collected && WindowsControlContract.IsValid(controls.Asr), "CIM has an ASR policy that the collector omitted.");
            foreach (var rule in controls.Asr.Rules!)
            {
                var mode = !asr.TryGetProperty(rule.RuleId, out var observed) ? "notConfigured" :
                    observed.ValueKind == JsonValueKind.Number && observed.TryGetInt32(out var action)
                        ? action switch { 0 => "disabled", 1 => "block", 2 => "audit", 6 => "warn", _ => null }
                        : null;
                Ensure(rule.Mode == mode, "An observed ASR rule differs from the CIM policy value.");
            }
        }

        var definition = controls.DefenderDefinitions;
        var defenderAfter = ReadNativeDefender();
        // Defender can refresh definitions while the Agent's sources are being measured.
        if (defenderBefore == defenderAfter && defenderAfter.UpdatedUtc is { } observedUpdate &&
            observedUpdate > DateTimeOffset.UnixEpoch && observedUpdate <= report.CollectedUtc)
        {
            Ensure(definition.UpdatedUtc == observedUpdate, "Defender signature time differs from Get-MpComputerStatus.");
            var version = defenderAfter.Version;
            if (version is not null && WindowsControlContract.IsDefinitionVersion(version) && !version.All(c => c is '0' or '.'))
                Ensure(definition.Version == version, "Defender signature version differs from Get-MpComputerStatus.");
            if (defenderAfter.OutOfDate is { } outOfDate)
                Ensure(definition.OutOfDate == outOfDate, "Defender's reported definition status differs from Get-MpComputerStatus.");
        }
        else if (defenderBefore != defenderAfter)
        {
            Console.WriteLine("Defender changed its independent definition observation during native collection.");
        }
        Ensure(definition.AgeDays == report.Defender.SignatureAgeDays && definition.RunningMode == report.Defender.RunningMode,
            "The old and new Defender observations did not share the same source state.");
        Console.WriteLine("Native Windows control telemetry matched available independent Windows observations.");
    }

    private static bool? Flag(JsonElement value, string name) => value.GetProperty(name).ValueKind switch
    {
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        _ => null
    };

    private static void VerifyAsr()
    {
        var pc = WindowsControlContract.AsrOfficeChildProcesses;
        var executable = WindowsControlContract.AsrOfficeExecutableContent;
        var email = WindowsControlContract.AsrEmailExecutableContent;
        var report = WindowsControlTelemetryNormalizer.Asr(new[] { email, OtherRule, pc.ToUpperInvariant() }, new uint[] { 6, 1, 2 });
        Ensure(report.Availability == Collected && report.Rules is { Count: 3 } rules &&
            rules.Select(rule => rule.RuleId).SequenceEqual(WindowsControlContract.SelectedAsrRuleIds) &&
            rules.Single(rule => rule.RuleId == pc).Mode == "audit" && rules.Single(rule => rule.RuleId == email).Mode == "warn" &&
            rules.Single(rule => rule.RuleId == executable).Mode == "notConfigured" &&
            WindowsControlContract.IsValid(report), "ASR did not retain the selected rule modes and omit unrelated IDs.");

        var ids = Array.CreateInstance(typeof(string), [2], [1]);
        ids.SetValue(pc, 1);
        ids.SetValue(email, 2);
        var modes = WindowsControlTelemetryNormalizer.Asr(ids, new byte[] { 0, 1 }).Rules!;
        Ensure(modes.Single(rule => rule.RuleId == pc).Mode == "disabled" && modes.Single(rule => rule.RuleId == email).Mode == "block",
            "The adapter did not pair the SAFEARRAY values by relative index or recognize the action codes.");
        Ensure(WindowsControlTelemetryNormalizer.Asr(new[] { pc }, new[] { 255 }).Rules!.Single(rule => rule.RuleId == pc).Mode is null,
            "A new Defender action must be Unknown.");
        Ensure(WindowsControlTelemetryNormalizer.Asr(Array.Empty<string>(), Array.Empty<byte>()).Rules!.All(rule => rule.Mode == "notConfigured"),
            "An explicit empty rule list does not contain configured selections.");

        foreach (var invalid in new (object? Ids, object? Actions)[]
        {
            (null, null), (new[] { pc }, Array.Empty<byte>()), (new[] { pc, pc.ToUpperInvariant() }, new byte[] { 1, 0 }),
            (new[] { "synthetic invalid rule name" }, new byte[] { 0 }), (new string[1, 1], new byte[] { 1 }),
            (new string[WindowsControlTelemetryNormalizer.MaximumAsrEntries + 1], new byte[WindowsControlTelemetryNormalizer.MaximumAsrEntries + 1])
        })
            Ensure(WindowsControlTelemetryNormalizer.Asr(invalid.Ids, invalid.Actions) == new AsrTelemetry(Unavailable),
                "Malformed or unbounded ASR provider data must produce no selected values.");
    }

    private static void VerifyValues()
    {
        Ensure(WindowsControlTelemetryNormalizer.SecureBoot(0) == false && WindowsControlTelemetryNormalizer.SecureBoot(1) == true &&
            WindowsControlTelemetryNormalizer.SecureBoot(2) is null && WindowsControlTelemetryNormalizer.SecureBoot("1") is null &&
            WindowsControlTelemetryNormalizer.SecureBoot(null) is null, "The Secure Boot value must be an explicit Boolean DWORD.");
        Ensure(WindowsControlTelemetryNormalizer.Tpm(0, 1) == new TpmTelemetry(Collected, true, "1.2") &&
            WindowsControlTelemetryNormalizer.Tpm(0, 2) == new TpmTelemetry(Collected, true, "2.0") &&
            WindowsControlTelemetryNormalizer.Tpm(0, 3) == new TpmTelemetry(Collected, true) &&
            WindowsControlTelemetryNormalizer.Tpm(0x8028400F, 2) == new TpmTelemetry(Collected, false) &&
            WindowsControlTelemetryNormalizer.Tpm(0x80284012, 2) == new TpmTelemetry(TelemetryAvailability.AccessDenied) &&
            WindowsControlTelemetryNormalizer.Tpm(0x80284010, 0) == new TpmTelemetry(Unavailable),
            "TPM version, absence and probe errors must remain distinct.");
        Ensure(WindowsControlTelemetryNormalizer.CredentialGuard(new uint[] { 1, 2 }) == true &&
            WindowsControlTelemetryNormalizer.CredentialGuard(new uint[] { 2 }) == false &&
            WindowsControlTelemetryNormalizer.CredentialGuard(new uint[] { 0 }) == false &&
            WindowsControlTelemetryNormalizer.CredentialGuard(Array.Empty<uint>()) == false &&
            WindowsControlTelemetryNormalizer.CredentialGuard(new uint[] { 0, 1 }) is null &&
            WindowsControlTelemetryNormalizer.CredentialGuard(new object[] { 1, "2" }) is null &&
            WindowsControlTelemetryNormalizer.CredentialGuard(null) is null, "Credential Guard must use service code 1 from an actual array.");

        var status = new DefenderTelemetry(Collected, "passive", SignatureAgeDays: 2);
        var observed = WindowsControlTelemetryNormalizer.DefenderDefinitions("1.449.1373.0", "20260504135500.000000+120", false, status, Anchor);
        Ensure(observed == new DefenderDefinitionsTelemetry(Collected, "1.449.1373.0", Anchor.AddMinutes(-5), 2, "passive", false) &&
            WindowsControlContract.IsValid(observed, Anchor), "Defender definitions must retain the UTC timestamp, mode, age and vendor status.");
        var unknown = WindowsControlTelemetryNormalizer.DefenderDefinitions("0.0.0.0", "20260504120100.000000+000", "false", status, Anchor);
        Ensure(unknown == new DefenderDefinitionsTelemetry(Collected, AgeDays: 2, RunningMode: "passive"),
            "Sentinel version, future timestamps and non-Boolean status cannot be accepted as evidence.");
    }

    private static async Task VerifyBoundedCollectionAsync()
    {
        var endpoint = Guid.NewGuid();
        using var releaseAsr = new ManualResetEventSlim();
        var source = new WindowsSource(releaseAsr);
        var collector = new EndpointTelemetryCollector(source, TimeProvider.System, TimeSpan.FromSeconds(1));
        var collection = await collector.CollectAsync(endpoint, CancellationToken.None);
        var controls = collection.WindowsControls;
        Ensure(source.CombinedReads == 1 && source.LegacyReads == 0 && collection.Defender.SignatureAgeDays == 2 &&
            controls is not null && controls.DefenderDefinitions.AgeDays == 2 && controls.Asr == new AsrTelemetry(Unavailable) &&
            controls.SecureBoot == new SecureBootTelemetry(TelemetryAvailability.AccessDenied) &&
            controls.Tpm == new TpmTelemetry(TelemetryAvailability.Unsupported) &&
            controls.CredentialGuard == new CredentialGuardTelemetry(Unavailable) && collector.LingeringSections == 1,
            "New sections must share the Defender read and isolate hangs, contract violations and access failures.");

        await collector.CollectAsync(endpoint, CancellationToken.None);
        Ensure(source.AsrReads == 1 && source.CombinedReads == 2 && collector.LingeringSections == 1,
            "A timed-out control cannot start a second concurrent read.");
        releaseAsr.Set();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        while (collector.LingeringSections != 0) await Task.Delay(20, timeout.Token);
        var resumed = await collector.CollectAsync(endpoint, timeout.Token);
        Ensure(source.AsrReads == 2 && resumed.WindowsControls?.Asr.Availability == Collected &&
            EndpointTelemetryContract.IsValid(resumed, DateTimeOffset.UtcNow), "The control must resume after its earlier read completes.");
    }

    private static void Ensure(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class WindowsSource(ManualResetEventSlim releaseAsr) : IEndpointTelemetrySource, IWindowsControlTelemetrySource
    {
        private readonly UnsupportedEndpointTelemetrySource _legacy = new();
        private int _combinedReads;
        private int _legacyReads;
        private int _asrReads;

        public int CombinedReads => Volatile.Read(ref _combinedReads);
        public int LegacyReads => Volatile.Read(ref _legacyReads);
        public int AsrReads => Volatile.Read(ref _asrReads);

        public DefenderObservation ReadDefenderStatus(DateTimeOffset collectedUtc)
        {
            Interlocked.Increment(ref _combinedReads);
            return new(new DefenderTelemetry(Collected, "normal", SignatureAgeDays: 2),
                new DefenderDefinitionsTelemetry(Collected, "1.2.3.4", collectedUtc.AddDays(-2), 2, "normal", false));
        }

        public AsrTelemetry ReadAsr()
        {
            Interlocked.Increment(ref _asrReads);
            releaseAsr.Wait(TimeSpan.FromSeconds(30));
            return WindowsControlTelemetryNormalizer.Asr(Array.Empty<string>(), Array.Empty<byte>());
        }

        public SecureBootTelemetry ReadSecureBoot() => throw new UnauthorizedAccessException();
        public TpmTelemetry ReadTpm() => throw new DllNotFoundException();
        public CredentialGuardTelemetry ReadCredentialGuard() => new(TelemetryAvailability.AccessDenied, true, true);
        public BitLockerTelemetry ReadBitLocker() => _legacy.ReadBitLocker();
        public AntivirusTelemetry ReadAntivirus() => _legacy.ReadAntivirus();
        public DefenderTelemetry ReadDefender()
        {
            Interlocked.Increment(ref _legacyReads);
            return _legacy.ReadDefender();
        }
        public LocalAdministratorsTelemetry ReadLocalAdministrators() => _legacy.ReadLocalAdministrators();
        public WindowsUpdateTelemetry ReadWindowsUpdate(DateTimeOffset collectedUtc) => _legacy.ReadWindowsUpdate(collectedUtc);
        public PendingRebootTelemetry ReadPendingReboot() => _legacy.ReadPendingReboot();
        public SecurityServicesTelemetry ReadServices() => _legacy.ReadServices();
        public InstalledSoftwareTelemetry ReadSoftware() => _legacy.ReadSoftware();
    }
}
