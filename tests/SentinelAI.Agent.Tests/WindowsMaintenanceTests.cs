using System.Globalization;
using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.Extensions.Logging.Abstractions;
using SentinelAI.Agent;
using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.WindowsMaintenance;

internal static class WindowsMaintenanceTests
{
    private const string Collected = TelemetryAvailability.Collected;
    private const string Unavailable = TelemetryAvailability.Unavailable;
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly Guid EndpointId = Guid.Parse("ece905d1-b60f-4e75-861b-5db94e639877");

    public static async Task RunAsync()
    {
        VerifyContract();
        await VerifyBoundedCollectionAsync();
        await VerifyProtectedSnapshotAsync();
        await VerifyProtectedSnapshotScheduleAsync();
        await VerifyUploaderAsync();
        Console.WriteLine("Windows maintenance Agent contract, collection, protected snapshot and upload tests passed.");
    }

    public static async Task RunNativeAcceptanceAsync()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new InvalidOperationException("Native Windows maintenance acceptance requires Windows.");
        }

        var source = new WindowsMaintenanceSource(new WindowsEndpointTelemetrySource());
        var collector = new WindowsMaintenanceCollector(source, TimeProvider.System);
        var report = await collector.CollectAsync(EndpointId, CancellationToken.None);
        Ensure(WindowsMaintenanceContract.IsValid(report, DateTimeOffset.UtcNow),
            "The Windows maintenance adapter did not produce a valid report.");
        CompareNativeSources(report);
        Console.WriteLine($"Native Windows maintenance telemetry: missing={report.MissingUpdates.Availability}, " +
                          $"failures={report.Failures.Availability}, restart={report.Restart.Availability}, " +
                          $"boot={report.Restart.BootAvailability}.");
    }

    private static void VerifyContract()
    {
        var source = new FakeSource();
        var report = new WindowsMaintenanceReport(WindowsMaintenanceContract.CurrentSchemaVersion, EndpointId, Now,
            source.ReadMissingUpdates(Now), source.ReadFailures(Now),
            new WindowsRestartObservation(Collected, Collected, Now.AddDays(-4), false, true, null));
        var json = JsonSerializer.Serialize(report, WindowsMaintenanceContract.Json);
        var roundTrip = JsonSerializer.Deserialize<WindowsMaintenanceReport>(json, WindowsMaintenanceContract.Json);
        Ensure(WindowsMaintenanceContract.IsValid(roundTrip, Now) &&
               JsonSerializer.Serialize(roundTrip, WindowsMaintenanceContract.Json) == json,
            "The synthetic maintenance report did not round-trip.");

        var invalid = new[]
        {
            report with { SchemaVersion = 2 },
            report with { EndpointId = Guid.Empty },
            report with { CollectedUtc = Now.AddMinutes(6) },
            report with { MissingUpdates = report.MissingUpdates with { Availability = Unavailable } },
            report with { MissingUpdates = report.MissingUpdates with { TotalCount = 0 } },
            report with { MissingUpdates = report.MissingUpdates with { CatalogLastSearchUtc = Now.AddSeconds(1) } },
            report with { Failures = report.Failures with { Truncated = null } },
            report with { Failures = report.Failures with { Items = [new(Now.AddDays(-31), "Synthetic old failure", null)] } },
            report with { Failures = report.Failures with { Items = [new(Now.AddHours(-2), "Synthetic failure", "0x00000000")] } },
            report with { Restart = report.Restart with { LastBootUtc = Now.AddSeconds(1) } },
            report with { Restart = report.Restart with { BootAvailability = Unavailable } },
            report with { Restart = report.Restart with { Availability = Unavailable } }
        };
        Ensure(invalid.All(candidate => !WindowsMaintenanceContract.IsValid(candidate, Now)),
            "The maintenance contract accepted contradictory evidence or an invalid bound.");
        Ensure(WindowsMaintenanceContract.IsValid(report with
        {
            MissingUpdates = new MissingWindowsUpdates(Collected, TotalCount: 0, Updates: [])
        }, Now), "A successful query can return zero results while its catalog age is unknown.");

        var maximalTitle = new string('\u0142', WindowsMaintenanceContract.MaxTitleLength);
        var maximalReport = report with
        {
            MissingUpdates = new MissingWindowsUpdates(Collected, Now, int.MaxValue,
                Enumerable.Range(1, WindowsMaintenanceContract.MaxMissingUpdates).Select(index =>
                    new MissingWindowsUpdate(new Guid(index, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0), int.MaxValue, maximalTitle,
                        Enumerable.Range(1, WindowsMaintenanceContract.MaxKbIds).Select(n => $"KB123456789{n}").ToArray())).ToArray()),
            Failures = new WindowsUpdateFailures(Collected,
                Enumerable.Repeat(new WindowsUpdateFailure(Now, maximalTitle, "0xFFFFFFFF"),
                    WindowsMaintenanceContract.MaxFailures).ToArray(), true)
        };
        var maximalLength = JsonSerializer.SerializeToUtf8Bytes(maximalReport, WindowsMaintenanceContract.Json).Length;
        Ensure(WindowsMaintenanceContract.IsValid(maximalReport, Now) &&
               maximalLength < WindowsMaintenanceContract.MaximumRequestBytes,
            "The accepted maintenance fields can exceed the request budget.");
    }

    private static async Task VerifyBoundedCollectionAsync()
    {
        using var release = new ManualResetEventSlim();
        var source = new FakeSource { BlockMissing = release, DenyHistory = true };
        var collector = new WindowsMaintenanceCollector(source, new ManualTimeProvider(Now), TimeSpan.FromSeconds(1));
        try
        {
            var first = await collector.CollectAsync(EndpointId, CancellationToken.None);
            Ensure(WindowsMaintenanceContract.IsValid(first, Now) &&
                   first.MissingUpdates.Availability == Unavailable && first.MissingUpdates.Updates is null &&
                   first.Failures.Availability == TelemetryAvailability.AccessDenied && first.Failures.Items is null &&
                   first.Restart is { Availability: Collected, BootAvailability: Collected,
                       ComponentServicing: false, WindowsUpdate: true, PendingFileRename: null },
                "A blocked catalog or inaccessible history hid unrelated restart observations.");
            var second = await collector.CollectAsync(EndpointId, CancellationToken.None);
            Ensure(second.MissingUpdates.Availability == Unavailable && source.MissingReads == 1,
                "A timed-out catalog query was restarted concurrently.");
        }
        finally
        {
            release.Set();
        }

        // A held wait must be permitted to finish before its synchronization primitive is disposed.
        await source.MissingFinished.Task.WaitAsync(TimeSpan.FromSeconds(10));
    }

    private static async Task VerifyUploaderAsync()
    {
        var enrollment = new EnrollmentState(Guid.NewGuid(), EndpointId, Guid.NewGuid(), Guid.NewGuid(),
            "synthetic-credential", "http://127.0.0.1:5000", null);
        var options = new AgentOptions(new Uri("http://127.0.0.1:5000"), Path.GetFullPath("maintenance-uploader"),
            TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(5), TimeSpan.FromMinutes(1), null, null);
        var source = new FakeSource();
        var report = await new WindowsMaintenanceCollector(source, new ManualTimeProvider(Now))
            .CollectAsync(EndpointId, CancellationToken.None);
        var rejected = StubHttpHandler.Status(HttpStatusCode.NotFound);
        using var oldCore = new HttpClient(rejected);
        Ensure(await new HttpWindowsMaintenanceUploader(oldCore, options).SendAsync(report, enrollment, CancellationToken.None)
               == new TelemetryUploadOutcome(UploadResult.Incompatible, 404),
            "A Core that predates Windows maintenance must be treated as incompatible.");

        var accepted = StubHttpHandler.Status(HttpStatusCode.NoContent);
        using var currentCore = new HttpClient(accepted);
        Ensure(await new HttpWindowsMaintenanceUploader(currentCore, options).SendAsync(report, enrollment, CancellationToken.None)
               == new TelemetryUploadOutcome(UploadResult.Accepted, 204) &&
               accepted.LastMethod == HttpMethod.Post && accepted.LastPath == "/api/agent/windows-maintenance" &&
               accepted.LastAuthorization == $"SentinelAgent {EndpointId:D}.{enrollment.AgentCredential}" &&
               accepted.LastBody == JsonSerializer.Serialize(report, WindowsMaintenanceContract.Json),
            "The maintenance uploader used an unexpected route, authentication scheme or JSON body.");
    }

    private static async Task VerifyProtectedSnapshotAsync()
    {
        var programData = Directory.CreateTempSubdirectory("sentinelai-update-snapshot-");
        try
        {
            var root = Path.Combine(programData.FullName, "SentinelAI");
            var directory = Directory.CreateDirectory(Path.Combine(root, "WindowsMaintenance"));
            var path = Path.Combine(directory.FullName, "observation.json");
            Ensure(WindowsMaintenanceSnapshotReader.ResolvePath(Path.Combine(root, "Agent"), programData.FullName) == path &&
                   WindowsMaintenanceSnapshotReader.ResolvePath(Path.Combine(programData.FullName, "SentinelAI Agent", "Agent"),
                       programData.FullName) == Path.Combine(programData.FullName, "SentinelAI Agent", "WindowsMaintenance", "observation.json") &&
                   WindowsMaintenanceSnapshotReader.ResolvePath(Path.Combine(root, "Agent", "Other"), programData.FullName) is null &&
                   WindowsMaintenanceSnapshotReader.ResolvePath(Path.Combine(programData.FullName, "Other", "Agent"), programData.FullName) is null,
                "Only the fixed installed Agent data paths may use a protected snapshot.");

            var source = new FakeSource();
            var reader = new WindowsMaintenanceSnapshotReader(path);
            var collector = new WindowsMaintenanceCollector(source, new ManualTimeProvider(Now), reader);
            var absent = await collector.CollectAsync(EndpointId, CancellationToken.None);
            Ensure(absent is { UpdatesCollectedUtc: null, MissingUpdates.Availability: Unavailable,
                       Failures.Availability: Unavailable, Restart.BootAvailability: Collected } && source.MissingReads == 0,
                "An installed Agent without a snapshot must continue reporting restart data without querying the catalog.");

            var captured = Now.AddDays(-31);
            var snapshot = BuildSnapshot(captured);
            var json = JsonSerializer.Serialize(snapshot, WindowsMaintenanceContract.Json);
            File.WriteAllText(path, json);
            var observed = await collector.CollectAsync(EndpointId, CancellationToken.None);
            Ensure(WindowsMaintenanceContract.IsValid(observed, Now) && observed.CollectedUtc == Now &&
                   observed.UpdatesCollectedUtc == captured && observed.MissingUpdates.TotalCount == 1 &&
                   observed.Failures.Items is { Count: 1 } && source.MissingReads == 0,
                "Snapshot evidence and its source time must survive collection, including aged failure history.");

            File.WriteAllText(path, """{"unknown":true,""" + json[1..]);
            Ensure(reader.Read() is null, "A snapshot with an unknown member was accepted.");
            File.WriteAllText(path, """{"schemaVersion":1,""" + json[1..]);
            Ensure(reader.Read() is null, "A snapshot with a duplicate member was accepted.");
            using (var oversized = File.Create(path))
                oversized.SetLength(WindowsMaintenanceContract.MaximumRequestBytes + 1);
            Ensure(reader.Read() is null, "An oversized snapshot was accepted.");

            PublishSnapshot(path, BuildSnapshot(Now.AddSeconds(1)));
            var future = await collector.CollectAsync(EndpointId, CancellationToken.None);
            Ensure(future.UpdatesCollectedUtc is null && future.MissingUpdates.Availability == Unavailable,
                "A future update observation must not be sent with an earlier report timestamp.");

            var target = Path.Combine(directory.FullName, "other.json");
            File.Move(path, target);
            File.WriteAllText(target, json);
            if (OperatingSystem.IsWindows())
            {
                Ensure(CreateHardLink(path, target, IntPtr.Zero), "The test could not create an NTFS hard link.");
                Ensure(reader.Read() is null, "An NTFS hard link was accepted as an installed snapshot.");
            }
            else
            {
                File.CreateSymbolicLink(path, target);
                Ensure(reader.Read() is null, "A symbolic link was accepted as an installed snapshot.");
            }

            File.Delete(path);
            PublishSnapshot(path, BuildSnapshot(Now));
            Ensure(reader.Read()?.CollectedUtc == Now, "The reader did not recover after an atomic update.");
        }
        finally
        {
            programData.Delete(recursive: true);
        }
    }

    private static async Task VerifyProtectedSnapshotScheduleAsync()
    {
        var directory = Directory.CreateTempSubdirectory("sentinelai-update-worker-");
        try
        {
            var path = Path.Combine(directory.FullName, "observation.json");
            var link = new AgentLink();
            var source = new FakeSource();
            var time = new ManualTimeProvider(Now);
            var collector = new WindowsMaintenanceCollector(source, time, new WindowsMaintenanceSnapshotReader(path));
            var uploader = new SnapshotUploader();
            using var worker = new WindowsMaintenanceWorker(link, collector, uploader, time,
                NullLogger<WindowsMaintenanceWorker>.Instance,
                new WindowsMaintenanceTimings(TimeSpan.FromHours(6), TimeSpan.FromSeconds(2), TimeSpan.FromMilliseconds(50)));
            await worker.StartAsync(CancellationToken.None);
            try
            {
                link.Publish(new EnrollmentState(Guid.NewGuid(), EndpointId, Guid.NewGuid(), Guid.NewGuid(),
                    "synthetic-credential", "http://127.0.0.1:5000", null));
                var report = await uploader.NextAsync();
                Ensure(report.UpdatesCollectedUtc is null, "The initial report should be delivered before the snapshot exists.");

                var first = Now.AddMinutes(-2);
                PublishSnapshot(path, BuildSnapshot(first));
                report = await uploader.NextAsync();
                Ensure(report.UpdatesCollectedUtc == first, "A new protected snapshot was not delivered promptly.");
                await Task.Delay(250);
                Ensure(!uploader.Sent.Reader.TryRead(out _), "Polling unchanged evidence must not upload repeatedly.");

                var second = Now.AddMinutes(-1);
                uploader.Result = UploadResult.Failed;
                PublishSnapshot(path, BuildSnapshot(second));
                report = await uploader.NextAsync();
                Ensure(report.UpdatesCollectedUtc == second && source.MissingReads == 0,
                    "An updated snapshot did not advance Windows Update evidence without reading WUA under the Agent identity.");

                PublishSnapshot(path, BuildSnapshot(Now));
                await Task.Delay(250);
                Ensure(!uploader.Sent.Reader.TryRead(out _), "A new snapshot bypassed the delivery backoff.");
                uploader.Result = UploadResult.Accepted;
                report = await uploader.NextAsync();
                Ensure(report.UpdatesCollectedUtc == Now,
                    "The retried delivery did not include the latest snapshot.");
            }
            finally
            {
                await worker.StopAsync(CancellationToken.None);
            }
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static WindowsMaintenanceUpdateSnapshot BuildSnapshot(DateTimeOffset captured)
    {
        var source = new FakeSource();
        return new WindowsMaintenanceUpdateSnapshot(WindowsMaintenanceContract.CurrentSchemaVersion, captured,
            source.ReadMissingUpdates(captured), source.ReadFailures(captured));
    }

    private static void PublishSnapshot(string path, WindowsMaintenanceUpdateSnapshot snapshot)
    {
        var temporary = path + ".tmp";
        File.WriteAllText(temporary, JsonSerializer.Serialize(snapshot, WindowsMaintenanceContract.Json));
        File.Move(temporary, path, overwrite: true);
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateHardLinkW", ExactSpelling = true, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateHardLink(string link, string target, IntPtr reserved);

    [SupportedOSPlatform("windows")]
    private static void CompareNativeSources(WindowsMaintenanceReport report)
    {
        // Use the same read-only settings from the independent PowerShell binding. Neither query is online.
        var native = EndpointTelemetryTests.PowerShellJson("""
            $boot = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime.ToUniversalTime().ToString('o')
            $scan = $false
            $history = $false
            try {
              $search = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
              $search.CanAutomaticallyUpgradeService = $false
              $search.Online = $false
              $history = $search.GetTotalHistoryCount() -ge 0
              $scan = [int]($search.Search("IsInstalled=0 and IsHidden=0 and Type='Software' and DeploymentAction='Installation'").ResultCode) -eq 2
            } catch {}
            [pscustomobject]@{ boot = $boot; scan = $scan; history = $history } | ConvertTo-Json -Compress
            """);
        var boot = DateTimeOffset.Parse(native.GetProperty("boot").GetString()!, CultureInfo.InvariantCulture);
        Ensure(report.Restart is { Availability: Collected, BootAvailability: Collected, LastBootUtc: { } observed } &&
               (observed - boot).Duration() < TimeSpan.FromSeconds(1),
            "The boot time or restart markers were unavailable or disagreed with the Windows reference.");
        Ensure(!native.GetProperty("scan").GetBoolean() || report.MissingUpdates.Availability == Collected,
            $"Windows Update Agent's offline catalog worked in PowerShell but the Agent reported {report.MissingUpdates.Availability}.");
        Ensure(!native.GetProperty("history").GetBoolean() || report.Failures.Availability == Collected,
            $"Windows Update Agent's local history worked in PowerShell but the Agent reported {report.Failures.Availability}.");
    }

    private static void Ensure(bool condition, string message)
    {
        if (!condition)
        {
            throw new InvalidOperationException(message);
        }
    }

    private sealed class FakeSource : IWindowsMaintenanceSource
    {
        private int _missingReads;
        public ManualResetEventSlim? BlockMissing { get; init; }
        public bool DenyHistory { get; init; }
        public int MissingReads => Volatile.Read(ref _missingReads);
        public TaskCompletionSource MissingFinished { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public MissingWindowsUpdates ReadMissingUpdates(DateTimeOffset collectedUtc)
        {
            Interlocked.Increment(ref _missingReads);
            BlockMissing?.Wait();
            MissingFinished.TrySetResult();
            return new MissingWindowsUpdates(Collected, collectedUtc.AddHours(-2), 1,
                [new(Guid.NewGuid(), 3, "Synthetic security update", ["KB4050000"])]);
        }

        public WindowsUpdateFailures ReadFailures(DateTimeOffset collectedUtc) =>
            DenyHistory ? throw new UnauthorizedAccessException() : new WindowsUpdateFailures(Collected,
                [new(collectedUtc.AddDays(-5), "Synthetic installation failure", "0x80070005")], false);

        public PendingRebootTelemetry ReadRestartMarkers() => new(Collected, false, true);

        public WindowsBootObservation ReadLastBoot(DateTimeOffset collectedUtc) => new(Collected, collectedUtc.AddDays(-4));
    }

    private sealed class SnapshotUploader : IWindowsMaintenanceUploader
    {
        public Channel<WindowsMaintenanceReport> Sent { get; } = Channel.CreateUnbounded<WindowsMaintenanceReport>();
        public volatile UploadResult Result = UploadResult.Accepted;

        public async Task<WindowsMaintenanceReport> NextAsync() =>
            await Sent.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10));

        public Task<TelemetryUploadOutcome> SendAsync(WindowsMaintenanceReport report, EnrollmentState enrollment,
            CancellationToken cancellationToken)
        {
            var result = Result;
            Ensure(Sent.Writer.TryWrite(report), "The test uploader could not record a maintenance report.");
            return Task.FromResult(new TelemetryUploadOutcome(result, result == UploadResult.Accepted ? 204 : 503));
        }
    }
}
