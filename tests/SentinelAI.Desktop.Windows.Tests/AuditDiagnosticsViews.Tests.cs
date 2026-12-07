using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Automation.Provider;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Interop;
using SentinelAI.Contracts.Auditing;
using SentinelAI.Desktop;
using SentinelAI.Desktop.Foundation;
using SentinelAI.Desktop.Services;
using SentinelAI.Desktop.Views;
using SentinelAI.Localization;

internal static partial class Program
{
    private static async Task AuditDiagnosticsViewsAsync()
    {
        var previous = Localizer.Current;
        try
        {
            Localizer.Use(UiLanguage.English);
            await AuditDiagnosticsViewAsync(UiLanguage.English, OperatorRole.Technician);
            Localizer.Use(UiLanguage.Polish);
            await AuditDiagnosticsViewAsync(UiLanguage.Polish, OperatorRole.Reader);
        }
        finally { Localizer.Use(previous); }
    }

    private static async Task AuditDiagnosticsViewAsync(UiLanguage language, OperatorRole restrictedRole)
    {
        using var shell = new ShellViewModel(new FakeCoreClient(), "audit-test");
        var authentication = new FakeAuthenticationClient { AllowSignIn = true };
        using var auth = new AuthenticationViewModel(authentication, new FakeAdministratorSetup { Created = true });
        var client = new NativeAuditClient();
        var directory = Directory.CreateTempSubdirectory("sentinelai-audit-native-");
        var selectedFile = Path.Combine(directory.FullName, "selected-support.zip");
        var pickerCalls = 0;
        var pickerConfigured = false;
        Window? dialogOwner = null;
        var saver = new WindowsReportSaveService(() => dialogOwner, (dialog, owner) =>
        {
            pickerCalls++;
            pickerConfigured = ReferenceEquals(owner, dialogOwner) && dialog.FileName == "SentinelAI-support.zip" &&
                dialog.DefaultExt.TrimStart('.') == "zip" && dialog.Filter.EndsWith("|*.zip", StringComparison.Ordinal) &&
                dialog.Title == Localizer.T("Save support package") &&
                dialog.AddExtension && dialog.OverwritePrompt && dialog.CheckPathExists && dialog.ValidateNames;
            dialog.FileName = selectedFile;
            return true;
        });
        using var model = new AuditViewModel(client, saver);
        var bindingSource = PresentationTraceSources.DataBindingSource;
        var previousLevel = bindingSource.Switch.Level;
        using var bindings = new BindingTrace();
        bindingSource.Switch.Level = SourceLevels.Warning;
        bindingSource.Listeners.Add(bindings);
        var window = new MainWindow(shell, auth, null, null, null, null, null, null, null, null, audit: model)
        {
            Width = 640, Height = 480
        };
        dialogOwner = window;
        try
        {
            window.Show();
            var handle = new WindowInteropHelper(window).Handle;
            Ensure(handle != IntPtr.Zero && NativeMethods.IsWindow(handle), "The audit fixture did not open a native window.");
            await WaitForAsync(() => auth.State == AuthenticationState.SignedOut, "The audit fixture did not reach sign-in.");
            var page = shell.Pages.Single(item => item.Id == PageId.AuditDiagnostics);
            shell.CurrentPage = page;
            var content = RequireControl<ContentControl>(window, "PageContent");
            await FlushAsync();
            Ensure(client.PageReads == 0 && !content.IsVisible, "Audit data was requested or displayed before sign-in.");

            auth.Username = NativeAuditClient.ActorName;
            await auth.SignInAsync("Synthetic-Audit-Native!".AsMemory());
            await WaitForAsync(() => model.Rows.Count > 0, "The administrator audit workspace did not load.");
            await FlushAsync();
            var view = Descendants<AuditDiagnosticsView>(window).Single();
            var heading = AuditControl<TextBlock>(view, "PageHeading");
            var title = language == UiLanguage.Polish ? "Audyt i diagnostyka" : "Audit and diagnostics";
            Ensure(heading.IsVisible && heading.Text == title && page.Title == title &&
                UIElementAutomationPeer.CreatePeerForElement(heading)?.GetName() == title,
                "The audit workspace lacked its localized and accessible heading.");
            var scroll = AuditControl<ScrollViewer>(view, "AuditDiagnosticsScroll");
            Ensure(scroll.ViewportWidth > 0 && scroll.ViewportHeight > 0 && scroll.ScrollableHeight > 0 && scroll.ScrollableWidth == 0,
                $"The audit workspace did not fit or scroll at 640×480 in {language}.");

            var rows = AuditControl<ListBox>(view, "AuditRows");
            rows.UpdateLayout();
            var realized = Enumerable.Range(0, rows.Items.Count).Count(index => rows.ItemContainerGenerator.ContainerFromIndex(index) is not null);
            Ensure(VirtualizingPanel.GetIsVirtualizing(rows) && VirtualizingPanel.GetScrollUnit(rows) == ScrollUnit.Pixel &&
                realized > 0 && realized < rows.Items.Count, "The audit list created a native container for every row.");
            Ensure(ContainsAuditText(rows, NativeAuditClient.ActorName) && ContainsAuditText(rows, "2026-12-05 12:00:00 UTC") &&
                ContainsAuditText(rows, NativeAuditClient.AlertId.ToString("D")) &&
                ContainsAuditText(rows, Localizer.T("Succeeded") + " · HTTP 200"),
                "The audit rows omitted their actor, UTC time, target or result.");

            var filter = AuditControl<ComboBox>(view, "AuditActionFilter");
            filter.BringIntoView();
            await FlushAsync();
            AssertInsideWindow(window, filter);
            var option = model.ActionOptions.Single(item => item.Code == "alert.status");
            Ensure(!string.IsNullOrWhiteSpace(UIElementAutomationPeer.CreatePeerForElement(filter)?.GetName()) &&
                option.Label == (language == UiLanguage.Polish ? "Zmień status alertu" : "Change alert status"),
                "The action filter lacked a localized value and accessible name.");
            filter.SetCurrentValue(Selector.SelectedItemProperty, option);
            filter.GetBindingExpression(Selector.SelectedItemProperty)?.UpdateSource();
            await InvokeAuditButtonAsync(window, view, "AuditApplyFilter");
            await WaitForAsync(() => client.LastAction == "alert.status" && model.Rows.All(row => row.ActionText == option.Label),
                "The audit action filter did not scope the rows.");

            var expectedBefore = client.FilteredNextBefore;
            await InvokeAuditButtonAsync(window, view, "AuditLoadMore");
            await WaitForAsync(() => client.LastAction == "alert.status" && client.LastBefore == expectedBefore &&
                model.Rows.Any(row => row.ActorText.Contains(NativeAuditClient.EarlierActor, StringComparison.Ordinal)),
                "Loading the next page lost the action, cursor or earlier event.");
            Ensure(!AuditControl<Button>(view, "AuditLoadMore").IsEnabled, "An exhausted audit page still offered earlier records.");

            await InvokeAuditButtonAsync(window, view, "AuditSaveDiagnostics");
            await WaitForAsync(() => File.Exists(selectedFile) && model.DiagnosticsStatusText.Contains("selected-support.zip", StringComparison.Ordinal),
                "The support package was not saved to the chosen path.");
            Ensure(pickerCalls == 1 && pickerConfigured && client.PackageRequests == 1 &&
                File.ReadAllBytes(selectedFile).SequenceEqual(client.PackageBytes) &&
                Directory.GetFiles(directory.FullName).SequenceEqual([selectedFile]),
                "The audit workspace used an unexpected picker or wrote outside the selected package.");

            shell.CurrentPage = shell.Pages.Single(item => item.Id == PageId.Devices);
            await FlushAsync();
            Ensure(model.Rows.Count == 0 && !model.CanSaveDiagnostics && model.DiagnosticsStatusText.Length == 0,
                "Leaving the audit workspace retained the history or package result.");
            shell.CurrentPage = page;
            await WaitForAsync(() => model.Rows.Count > 0 && client.LastAction is null, "Returning to the audit workspace did not load a clean page.");
            await FlushAsync();
            view = Descendants<AuditDiagnosticsView>(window).Single();

            client.Expire = true;
            await InvokeAuditButtonAsync(window, view, "AuditSaveDiagnostics");
            await WaitForAsync(() => !auth.IsSignedIn && !content.IsVisible, "An expired audit session left the workspace open.");
            Ensure(model.Rows.Count == 0 && !model.CanSaveDiagnostics && client.PackageRequests == 2 && pickerCalls == 1,
                "An expired audit session retained data or could still generate a package.");

            authentication.Role = restrictedRole;
            var reads = client.PageReads;
            auth.Username = "synthetic-audit-restricted";
            await auth.SignInAsync("Synthetic-Audit-Restricted!".AsMemory());
            await WaitForAsync(() => auth.IsSignedIn, "The restricted audit fixture did not sign in.");
            await FlushAsync();
            Ensure(shell.Pages.All(item => item.Id != PageId.AuditDiagnostics) &&
                !shell.NavigateCommand.CanExecute(PageId.AuditDiagnostics) &&
                !Descendants<AuditDiagnosticsView>(content).Any() && client.PageReads == reads,
                "A nonadministrator could open or query the audit workspace.");
            Ensure(bindings.Messages.Count == 0, "Native audit bindings produced warnings/errors: " + string.Join(Environment.NewLine, bindings.Messages));
        }
        finally
        {
            bindingSource.Listeners.Remove(bindings);
            bindingSource.Switch.Level = previousLevel;
            if (window.IsVisible) window.Close();
            directory.Delete(recursive: true);
        }
    }

    private static T AuditControl<T>(DependencyObject view, string id) where T : FrameworkElement =>
        Descendants<T>(view).Single(control => AutomationProperties.GetAutomationId(control) == id);

    private static bool ContainsAuditText(DependencyObject rows, string value) =>
        Descendants<TextBlock>(rows).Any(text => text.Text.Contains(value, StringComparison.Ordinal));

    private static async Task InvokeAuditButtonAsync(Window window, FrameworkElement view, string id)
    {
        var button = AuditControl<Button>(view, id);
        button.BringIntoView();
        await FlushAsync();
        AssertInsideWindow(window, button);
        var peer = UIElementAutomationPeer.CreatePeerForElement(button);
        Ensure(button.IsVisible && button.IsEnabled && peer is not null && !string.IsNullOrWhiteSpace(peer.GetName()) &&
            peer.GetPattern(PatternInterface.Invoke) is IInvokeProvider,
            "An audit action was unavailable or lacked an accessible name: " + id);
        ((IInvokeProvider)peer!.GetPattern(PatternInterface.Invoke)).Invoke();
        await FlushAsync();
    }

    private sealed class NativeAuditClient : IAuditClient
    {
        public const string ActorName = "synthetic-audit-owner";
        public const string EarlierActor = "synthetic-earlier-operator";
        public static readonly Guid AlertId = Guid.Parse("1ad180c2-68b7-4b54-a896-eb013479981d");
        private static readonly DateTimeOffset Anchor = new(2026, 12, 5, 12, 0, 0, TimeSpan.Zero);
        public byte[] PackageBytes { get; } = CreatePackage();
        public int PageReads { get; private set; }
        public int PackageRequests { get; private set; }
        public string? LastAction { get; private set; }
        public long? LastBefore { get; private set; }
        public long? FilteredNextBefore { get; private set; }
        public bool Expire { get; set; }

        public Task<DeviceReadResult<AuditPage>> GetAuditAsync(string? action, long? before, int limit, CancellationToken cancellationToken)
        {
            PageReads++;
            LastAction = action;
            LastBefore = before;
            if (Expire) return Task.FromResult(new DeviceReadResult<AuditPage>(DeviceReadOutcome.Unauthenticated));

            AuditEntry[] rows = before is { } cursor
                ? [Event(cursor - 1, action ?? "alert.status", EarlierActor, Anchor.AddHours(-1))]
                : Enumerable.Range(0, limit).Select(index => Event(200 - index,
                    action ?? (index % 2 == 0 ? "alert.status" : "alert.explanation"), ActorName, Anchor.AddSeconds(-index))).ToArray();
            long? next = before.HasValue ? null : rows[^1].Sequence;
            if (action is not null && !before.HasValue) FilteredNextBefore = next;
            return Task.FromResult(new DeviceReadResult<AuditPage>(DeviceReadOutcome.Success, new AuditPage(rows, next)));
        }

        public Task<DiagnosticsResult> GenerateDiagnosticsAsync(CancellationToken cancellationToken)
        {
            PackageRequests++;
            return Task.FromResult(Expire ? new DiagnosticsResult(DeviceReadOutcome.Unauthenticated) :
                new DiagnosticsResult(DeviceReadOutcome.Success, new DiagnosticsDocument(PackageBytes)));
        }

        private static AuditEntry Event(long sequence, string action, string actor, DateTimeOffset occurred) =>
            new(Guid.NewGuid(), sequence, occurred, action, "alert", AlertId,
                new AuditActor(Guid.NewGuid(), actor, "administrator"), "succeeded", 200);

        private static byte[] CreatePackage()
        {
            using var stream = new MemoryStream();
            using (var archive = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
            using (var writer = new StreamWriter(archive.CreateEntry("manifest.json").Open()))
                writer.Write("""{"synthetic":true}""");
            return stream.ToArray();
        }
    }
}
