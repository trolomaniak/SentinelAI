using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Reflection;
using System.Text;
using System.Text.Json;
using SentinelAI.Contracts.Auditing;
using SentinelAI.Contracts.OperatorAccess;
using SentinelAI.Desktop.Foundation;

internal static class AuditTests
{
    private const string AuditPath = "/api/admin/audit";
    private const string DiagnosticsPath = "/api/admin/diagnostics";
    private const string Token = "synthetic-audit-bearer";
    private const string Username = "synthetic-audit-administrator";
    private const string AlertAction = "alert.status";
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private static readonly DateTimeOffset Observed = new(2026, 12, 6, 9, 15, 0, TimeSpan.Zero);
    private static readonly AuditActor Actor = new(Guid.Parse("cc394a73-13bc-4acb-adb8-ec963cafbd63"), Username,
        OperatorAccessContract.Administrator);
    private static readonly AuditEntry Newest = new(Guid.Parse("bb3d5ca7-02a9-4281-90fa-7ea137b2abbf"), 23, Observed,
        AlertAction, "alert", Guid.Parse("73cfb29f-830d-4c69-8c14-67a2d4d0e531"), Actor, "succeeded", 200);
    private static readonly AuditEntry Previous = Newest with
    {
        EventId = Guid.Parse("aa281c2d-2fca-4913-9210-6b59cbaf7f17"), Sequence = 21,
        OccurredUtc = Observed.AddMinutes(-1), Outcome = "rejected", StatusCode = 409
    };
    private static readonly AuditEntry Older = Previous with
    {
        EventId = Guid.Parse("39102fe4-3c05-4abd-ad37-f66e097b99b6"), Sequence = 18, OccurredUtc = Observed.AddMinutes(-2),
        Actor = null
    };
    private static int _assertions;

    internal static async Task<int> RunAsync()
    {
        _assertions = 0;
        await AuditTransportAsync();
        await DiagnosticsTransportAsync();
        await WorkspaceAsync();
        await SaveLifecycleAsync();
        await FileSaveAsync();
        Console.WriteLine($"Desktop audit and diagnostics: {_assertions} assertions passed.");
        return _assertions;
    }

    private static async Task AuditTransportAsync()
    {
        var trust = new Trust();
        using var handler = new Handler();
        using var client = new HttpAuthenticationClient(trust, handler);

        var anonymous = await client.GetAuditAsync(null, null, 2, default);
        Check(anonymous.Outcome == DeviceReadOutcome.Unauthenticated && handler.Reads == 0,
            "The audit client attempted to read staff activity before authentication.");
        await SignInAsync(client);

        var page = new AuditPage([Newest, Previous], Previous.Sequence);
        handler.Respond = _ => Task.FromResult(Json(page));
        var read = await client.GetAuditAsync(AlertAction, 28, 2, default);
        Check(read is { Outcome: DeviceReadOutcome.Success, Value: { } audit } &&
            audit.Items.SequenceEqual(page.Items) && audit.NextBefore == Previous.Sequence,
            "The audit transport lost actor, target, result or pagination data.");
        Check(handler.LastUri?.AbsolutePath == AuditPath && handler.Method == HttpMethod.Get &&
            handler.Authorization == "Bearer " + Token && !handler.HadBody &&
            handler.LastUri.Query.TrimStart('?').Split('&').ToHashSet(StringComparer.Ordinal)
                .SetEquals(["limit=2", "before=28", "action=alert.status"]),
            "The audit request did not use the bounded authenticated route and exact filters.");

        var requests = handler.Reads;
        foreach (var invalid in new (string? Action, long? Before, int Limit)[]
                 { ("unsupported.audit.action", null, 2), (null, 0, 2), (null, null, 0), (null, null, AuditContract.MaximumPageSize + 1) })
        {
            var result = await client.GetAuditAsync(invalid.Action, invalid.Before, invalid.Limit, default);
            Check(result.Outcome != DeviceReadOutcome.Success && handler.Reads == requests, "Invalid audit pagination reached Core.");
        }

        foreach (var (malformed, cursor) in new (AuditPage Page, long Cursor)[]
                 {
                     (new([Newest, Newest], Newest.Sequence), 28),
                     (new([Previous, Newest], Previous.Sequence), 28),
                     (new([Newest], null), Newest.Sequence),
                     (new([Newest with { Action = "unexpected" }], null), 28),
                     (new([Newest with { Action = "auth.login" }], null), 28),
                     (new([Newest with { OccurredUtc = Observed.ToOffset(TimeSpan.FromHours(2)) }], null), 28),
                     (new([Newest with { StatusCode = 12 }], null), 28),
                     (new([Newest with { Actor = Actor with { Role = "superuser" } }], null), 28),
                     (new([Previous], Previous.Sequence - 1), 28)
                 })
        {
            handler.Respond = _ => Task.FromResult(Json(malformed));
            Check((await client.GetAuditAsync(AlertAction, cursor, 2, default)).Outcome == DeviceReadOutcome.InvalidResponse,
                "The audit transport accepted inconsistent scope, order or response fields.");
        }

        trust.Allowed = false;
        requests = handler.Reads;
        Check((await client.GetAuditAsync(null, null, 2, default)).Outcome == DeviceReadOutcome.UntrustedConnection &&
              handler.Reads == requests, "An untrusted Core destination received the audit bearer.");
    }

    private static async Task DiagnosticsTransportAsync()
    {
        using var handler = new Handler();
        using var client = new HttpAuthenticationClient(new Trust(), handler);
        Check((await client.GenerateDiagnosticsAsync(default)).Outcome == DeviceReadOutcome.Unauthenticated && handler.Reads == 0,
            "The Desktop requested the support package without signing in.");
        await SignInAsync(client);
        var package = BuildPackage();
        handler.Respond = _ => Task.FromResult(Archive(new ByteArrayContent(package)));
        var generated = await client.GenerateDiagnosticsAsync(default);
        using (var document = generated.Document)
        {
            Check(generated.Outcome == DeviceReadOutcome.Success && document is not null && document.ByteCount == package.Length &&
                document.SuggestedFileName == "SentinelAI-support.zip", "The transport lost a valid package or adopted the server's filename.");
            var content = document!.CopyContent();
            try { Check(content.SequenceEqual(package), "The bounded downloadable package was modified."); }
            finally { Array.Clear(content); }
        }
        Check(handler.LastUri?.AbsolutePath == DiagnosticsPath && handler.LastUri.Query == string.Empty &&
              handler.Method == HttpMethod.Post && handler.Authorization == "Bearer " + Token && !handler.HadBody,
            "Generating diagnostics sent more than the authenticated empty POST request.");

        handler.Respond = _ => Task.FromResult(Archive(new ByteArrayContent(package), "text/html"));
        Check((await client.GenerateDiagnosticsAsync(default)).Outcome == DeviceReadOutcome.InvalidResponse,
            "Desktop accepted a support package with a different media type.");
        foreach (var entries in new[]
                 {
                     new[] { "core.json", "audit-summary.json", "raw.log" }, new[] { "core.json", "../audit-summary.json" },
                     new[] { "core.json", "core.json" }
                 })
        {
            handler.Respond = _ => Task.FromResult(Archive(new ByteArrayContent(BuildPackage(entries))));
            Check((await client.GenerateDiagnosticsAsync(default)).Outcome == DeviceReadOutcome.InvalidResponse,
                "Desktop accepted undeclared, ambiguous or nested diagnostic archive entries.");
        }
        handler.Respond = _ => Task.FromResult(Archive(new ByteArrayContent(new byte[AuditContract.MaximumDiagnosticBytes + 1])));
        Check((await client.GenerateDiagnosticsAsync(default)).Outcome == DeviceReadOutcome.TooLarge,
            "Desktop accepted a declared package size above the transport bound.");

        var oversized = new byte[AuditContract.MaximumDiagnosticBytes + 4096];
        package.CopyTo(oversized, 0);
        using var stream = new CountingStream(oversized);
        handler.Respond = _ => Task.FromResult(Archive(new StreamContent(stream)));
        Check((await client.GenerateDiagnosticsAsync(default)).Outcome == DeviceReadOutcome.TooLarge &&
              stream.BytesRead > 0 && stream.BytesRead <= AuditContract.MaximumDiagnosticBytes + 1,
            "An oversized response without Content-Length escaped the diagnostic read bound.");

        var sent = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var response = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        handler.Respond = _ =>
        {
            sent.TrySetResult();
            return response.Task;
        };
        var obsolete = client.GenerateDiagnosticsAsync(default);
        await sent.Task.WaitAsync(TimeSpan.FromSeconds(5));
        client.SignOut();
        response.SetResult(Archive(new ByteArrayContent(package)));
        var late = await obsolete.WaitAsync(TimeSpan.FromSeconds(5));
        Check(late.Outcome != DeviceReadOutcome.Success && late.Document is null,
            "A late package from a previous authentication generation reached the caller.");
    }

    private static async Task WorkspaceAsync()
    {
        var client = new WorkspaceClient();
        using var model = new AuditViewModel(client, new SaveService());
        var firstPage = new AuditPage([Newest, Previous], Previous.Sequence);
        client.AuditResult = new(DeviceReadOutcome.Success, firstPage);
        await model.RefreshAsync();
        Check(model.Rows.Count == firstPage.Items.Count && model.HasMore && model.CanLoadMore &&
              client.LastAudit is (null, null, AuditContract.DefaultPageSize),
            "Opening audit did not load the first page at the workspace limit.");
        Check(model.Rows[0].ActorText.Contains(Username, StringComparison.Ordinal) &&
              model.Rows[0].OccurredText.Contains("UTC", StringComparison.Ordinal),
            "The audit workspace lost the actor or UTC observation time.");

        client.AuditResult = new(DeviceReadOutcome.Success, new AuditPage([Older], null));
        await model.LoadMoreAsync();
        Check(model.Rows.Count == 3 && !model.HasMore && !model.CanLoadMore && client.LastAudit.Before == Previous.Sequence,
            "Loading older rows lost the cursor or the displayed page.");

        model.SelectedAction = model.ActionOptions.Single(option => option.Code == AlertAction);
        client.AuditResult = new(DeviceReadOutcome.Success, new AuditPage([Newest], null));
        await model.RefreshAsync();
        Check(model.Rows.Count == 1 && client.LastAudit is (AlertAction, null, AuditContract.DefaultPageSize),
            "Applying an audit filter did not start a fresh first page.");

        var obsolete = new TaskCompletionSource<DeviceReadResult<AuditPage>>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.PendingAudit = obsolete.Task;
        var reading = model.RefreshAsync();
        model.CloseWorkspace();
        Check(client.AuditToken.IsCancellationRequested && model.Rows.Count == 0,
            "Closing the audit workspace retained the rows or an active read.");
        obsolete.SetResult(new(DeviceReadOutcome.Success, firstPage));
        await reading.WaitAsync(TimeSpan.FromSeconds(5));
        Check(model.Rows.Count == 0 && !model.HasMore, "A finished read from the closed audit workspace repopulated it.");

        var ended = 0;
        model.SessionExpired += (_, _) => ended++;
        client.PendingAudit = null;
        client.AuditResult = new(DeviceReadOutcome.Unauthenticated);
        await model.RefreshAsync();
        Check(ended == 1 && model.Rows.Count == 0, "Session expiry did not clear the protected audit workspace.");
    }

    private static async Task SaveLifecycleAsync()
    {
        var client = new WorkspaceClient();
        var saver = new SaveService();
        using var model = new AuditViewModel(client, saver);
        await model.SaveDiagnosticsAsync();
        Check(client.Generations == 0 && saver.Calls == 0, "A closed workspace could generate a support archive.");

        await model.RefreshAsync();
        using var package = new DiagnosticsDocument(BuildPackage());
        var owned = (byte[])typeof(DiagnosticsDocument).GetField("_content", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(package)!;
        client.Diagnostics = Task.FromResult(new DiagnosticsResult(DeviceReadOutcome.Success, package));
        await model.SaveDiagnosticsAsync();
        Check(saver.Calls == 1 && saver.LastPackageBytes > 0 && package.ByteCount == 0 && owned.All(value => value == 0),
            "A completed save did not release its owned archive.");
        try
        {
            _ = package.CopyContent();
            throw new InvalidOperationException("The finished document still allowed a copy.");
        }
        catch (ObjectDisposedException) { _assertions++; }

        using var cancelled = new DiagnosticsDocument(BuildPackage());
        client.Diagnostics = Task.FromResult(new DiagnosticsResult(DeviceReadOutcome.Success, cancelled));
        saver.Confirmation = Task.FromResult(new ReportSaveResult(ReportSaveOutcome.Cancelled));
        await model.SaveDiagnosticsAsync();
        Check(saver.Calls == 2 && cancelled.ByteCount == 0, "Cancelling the file chooser retained its diagnostic package.");

        var generated = new TaskCompletionSource<DiagnosticsResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.Diagnostics = generated.Task;
        var pending = model.SaveDiagnosticsAsync();
        model.CloseWorkspace();
        Check(client.DiagnosticsToken.IsCancellationRequested, "Closing the workspace did not cancel diagnostic generation.");
        using var latePackage = new DiagnosticsDocument(BuildPackage());
        generated.SetResult(new(DeviceReadOutcome.Success, latePackage));
        await pending.WaitAsync(TimeSpan.FromSeconds(5));
        Check(saver.Calls == 2 && latePackage.ByteCount == 0,
            "A late package from a closed workspace survived or opened a save dialog.");

        await model.RefreshAsync();
        using var saving = new DiagnosticsDocument(BuildPackage());
        client.Diagnostics = Task.FromResult(new DiagnosticsResult(DeviceReadOutcome.Success, saving));
        var confirmation = new TaskCompletionSource<ReportSaveResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        saver.Confirmation = confirmation.Task;
        pending = model.SaveDiagnosticsAsync();
        Check(saver.Calls == 3 && saver.LastPackageBytes > 0, "The diagnostic package did not reach the explicit file chooser.");
        model.CloseWorkspace();
        var closedStatus = model.DiagnosticsStatusText;
        Check(saver.SaveToken.IsCancellationRequested && saving.ByteCount == 0,
            "Closing the workspace while the save dialog was open retained its archive.");
        confirmation.SetResult(new(ReportSaveOutcome.Saved, "synthetic-selected.zip"));
        await pending.WaitAsync(TimeSpan.FromSeconds(5));
        Check(model.DiagnosticsStatusText == closedStatus, "A save confirmation from a closed session updated the workspace.");
    }

    private static byte[] BuildPackage() => BuildPackage(["core.json", "audit-summary.json"]);

    private static byte[] BuildPackage(string[] names)
    {
        using var stream = new MemoryStream();
        using (var archive = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var name in names)
            {
                using var entry = archive.CreateEntry(name).Open();
                entry.Write("{}"u8);
            }
        }
        return stream.ToArray();
    }

    private static async Task FileSaveAsync()
    {
        var directory = Directory.CreateTempSubdirectory("sentinelai-diagnostics-tests-");
        try
        {
            var bytes = BuildPackage();
            using var document = new DiagnosticsDocument(bytes);
            var unexpectedExtension = Path.Combine(directory.FullName, "synthetic.html");
            Check((await ReportFileWriter.SaveAsync(unexpectedExtension, document, false, default)).Outcome == ReportSaveOutcome.Failed &&
                  !File.Exists(unexpectedExtension), "A diagnostic archive accepted an unexpected file extension.");

            var target = Path.Combine(directory.FullName, "synthetic.zip");
            await File.WriteAllTextAsync(target, "synthetic pre-existing file");
            Check((await ReportFileWriter.SaveAsync(target, document, false, default)).Outcome == ReportSaveOutcome.Failed &&
                  await File.ReadAllTextAsync(target) == "synthetic pre-existing file", "A save replaced a destination that was not confirmed.");

            var saved = await ReportFileWriter.SaveAsync(target, document, true, default);
            Check(saved == new ReportSaveResult(ReportSaveOutcome.Saved, "synthetic.zip") &&
                  (await File.ReadAllBytesAsync(target)).SequenceEqual(bytes) && Directory.GetFiles(directory.FullName).Length == 1,
                  "The diagnostic writer changed the archive or left a temporary file next to the explicit destination.");
        }
        finally { directory.Delete(recursive: true); }
    }

    private static HttpResponseMessage Json<T>(T value) => new(HttpStatusCode.OK)
    {
        Content = new StringContent(JsonSerializer.Serialize(value, JsonOptions), Encoding.UTF8, "application/json")
    };

    private static HttpResponseMessage Archive(HttpContent content, string mediaType = "application/zip")
    {
        content.Headers.ContentType = new MediaTypeHeaderValue(mediaType);
        content.Headers.ContentDisposition = new ContentDispositionHeaderValue("attachment") { FileName = "server-supplied.zip" };
        return new(HttpStatusCode.OK) { Content = content };
    }

    private static async Task SignInAsync(HttpAuthenticationClient client) =>
        Check((await client.SignInAsync(Username, "synthetic-audit-password".AsMemory(), default)).Outcome == AuthenticationOutcome.Authenticated,
            "The diagnostic or audit transport fixture could not sign in.");

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
        _assertions++;
    }

    private sealed class Trust : ICoreEndpointTrust
    {
        public bool Allowed { get; set; } = true;
        public Task<bool> IsTrustedAsync(Uri origin, CancellationToken cancellationToken) => Task.FromResult(Allowed);
    }

    private sealed class Handler : HttpMessageHandler
    {
        public Func<CancellationToken, Task<HttpResponseMessage>> Respond { get; set; } =
            _ => throw new InvalidOperationException("Unexpected audit or diagnostics request.");
        public Uri? LastUri { get; private set; }
        public string? Authorization { get; private set; }
        public HttpMethod? Method { get; private set; }
        public bool HadBody { get; private set; }
        public int Reads { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri!.AbsolutePath == "/api/auth/login")
                return Task.FromResult(Json(new { tokenType = "Bearer", accessToken = Token, expiresIn = 900 }));
            if (request.RequestUri.AbsolutePath == "/api/admin/me")
                return Task.FromResult(Json(new { username = Username, role = OperatorAccessContract.Administrator }));
            LastUri = request.RequestUri;
            Authorization = request.Headers.Authorization?.ToString();
            Method = request.Method;
            HadBody = request.Content is not null;
            Reads++;
            return Respond(cancellationToken);
        }
    }

    private sealed class CountingStream(byte[] content) : MemoryStream(content)
    {
        public override bool CanSeek => false;
        public int BytesRead { get; private set; }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var count = await base.ReadAsync(buffer, cancellationToken);
            BytesRead += count;
            return count;
        }
    }

    private sealed class WorkspaceClient : IAuditClient
    {
        public (string? Action, long? Before, int Limit) LastAudit { get; private set; }
        public CancellationToken AuditToken { get; private set; }
        public CancellationToken DiagnosticsToken { get; private set; }
        public DeviceReadResult<AuditPage> AuditResult { get; set; } = new(DeviceReadOutcome.Success, new AuditPage([], null));
        public Task<DeviceReadResult<AuditPage>>? PendingAudit { get; set; }
        public Task<DiagnosticsResult> Diagnostics { get; set; } = Task.FromResult(new DiagnosticsResult(DeviceReadOutcome.Unavailable));
        public int Generations { get; private set; }

        public Task<DeviceReadResult<AuditPage>> GetAuditAsync(string? action, long? before, int limit, CancellationToken cancellationToken)
        {
            LastAudit = (action, before, limit);
            AuditToken = cancellationToken;
            return PendingAudit ?? Task.FromResult(AuditResult);
        }

        public Task<DiagnosticsResult> GenerateDiagnosticsAsync(CancellationToken cancellationToken)
        {
            Generations++;
            DiagnosticsToken = cancellationToken;
            return Diagnostics;
        }
    }

    private sealed class SaveService : IDiagnosticsSaveService
    {
        public Task<ReportSaveResult>? Confirmation { get; set; }
        public int Calls { get; private set; }
        public int LastPackageBytes { get; private set; }
        public CancellationToken SaveToken { get; private set; }

        public Task<ReportSaveResult> SaveAsync(DiagnosticsDocument document, CancellationToken cancellationToken)
        {
            Calls++;
            LastPackageBytes = document.ByteCount;
            SaveToken = cancellationToken;
            return Confirmation ?? Task.FromResult(new ReportSaveResult(ReportSaveOutcome.Saved, "synthetic-selected.zip"));
        }
    }
}
