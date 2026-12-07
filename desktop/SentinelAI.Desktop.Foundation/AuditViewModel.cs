using System.ComponentModel;
using SentinelAI.Contracts.Auditing;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Foundation;

public sealed class AuditViewModel(IAuditClient client, IDiagnosticsSaveService saver) : INotifyPropertyChanged, IDisposable
{
    private readonly object _gate = new();
    private AuditActionOption? _selectedAction;
    private string? _appliedAction;
    private CancellationTokenSource? _operation;
    private DiagnosticsDocument? _package;
    private long? _nextBefore;
    private bool _active;
    private bool _disposed;

    public event PropertyChangedEventHandler? PropertyChanged;
    public event EventHandler? SessionExpired;

    public IReadOnlyList<AuditRow> Rows { get; private set; } = [];
    public IReadOnlyList<AuditActionOption> ActionOptions { get; } = Array.AsReadOnly(new[] { new AuditActionOption(null, T("All actions")) }
        .Concat(AuditContract.Actions.Select(action => new AuditActionOption(action, AuditPresentation.ActionLabel(action)))).ToArray());
    public AuditActionOption SelectedAction
    {
        get { lock (_gate) return _selectedAction ?? ActionOptions[0]; }
        set
        {
            lock (_gate)
            {
                if (_disposed || !_active || _operation is not null || value is null || value == SelectedAction ||
                    !ActionOptions.Contains(value)) return;

                _selectedAction = value;
                _nextBefore = null;
                Rows = [];
                StatusText = T("Apply the selected action to read the audit trail.");
                Notify();
            }
        }
    }

    public bool CanRefresh { get { lock (_gate) return _active && !_disposed && _operation is null; } }
    public bool CanLoadMore { get { lock (_gate) return CanRefresh && HasMore; } }
    public bool HasMore { get { lock (_gate) return _nextBefore is not null && Rows.Count < AuditContract.MaximumEntries; } }
    public bool CanSaveDiagnostics => CanRefresh;
    public string StatusText { get; private set; } = string.Empty;
    public string DiagnosticsStatusText { get; private set; } = string.Empty;

    public Task RefreshAsync()
    {
        lock (_gate)
        {
            if (_disposed || _operation is not null) return Task.CompletedTask;
            _active = true;
            _appliedAction = SelectedAction.Code;
            Rows = [];
            _nextBefore = null;
            return StartRead(null);
        }
    }

    public Task LoadMoreAsync()
    {
        lock (_gate)
            return CanLoadMore ? StartRead(_nextBefore) : Task.CompletedTask;
    }

    private Task StartRead(long? before)
    {
        var operation = new CancellationTokenSource();
        _operation = operation;
        var action = _appliedAction;
        StatusText = T("Reading audit entries…");
        Notify();
        return ReadAsync(operation, action, before);
    }

    private async Task ReadAsync(CancellationTokenSource operation, string? action, long? before)
    {
        try
        {
            if (operation.IsCancellationRequested) return;
            var result = await client.GetAuditAsync(action, before, AuditContract.DefaultPageSize, operation.Token);
            lock (_gate)
            {
                if (!IsCurrent(operation)) return;
                if (EndsSession(result.Outcome)) { EndSession(); return; }

                if (result.Outcome == DeviceReadOutcome.Success && result.Value is { } page && IsExpectedPage(page, action, before))
                {
                    Rows = Array.AsReadOnly(Rows.Concat(page.Items.Select(AuditPresentation.ToRow))
                        .Take(AuditContract.MaximumEntries).ToArray());
                    _nextBefore = page.NextBefore;
                    StatusText = Rows.Count == 0 ? T("No audit entries match the selected action.") : string.Empty;
                }
                else StatusText = T("The audit trail could not be loaded.");
            }
        }
        catch (Exception)
        {
            lock (_gate)
                if (IsCurrent(operation)) StatusText = T("The audit trail could not be loaded.");
        }
        finally { Complete(operation); }
    }

    private static bool IsExpectedPage(AuditPage page, string? action, long? before) =>
        page.Items.Count <= AuditContract.DefaultPageSize &&
        (page.NextBefore is null || page.Items.Count != 0 && page.NextBefore == page.Items[^1].Sequence) &&
        (before is null || page.Items.Count == 0 || page.Items[0].Sequence < before) &&
        (action is null || page.Items.All(item => item.Action == action));

    public Task SaveDiagnosticsAsync()
    {
        CancellationTokenSource operation;
        lock (_gate)
        {
            if (!CanSaveDiagnostics) return Task.CompletedTask;
            operation = new CancellationTokenSource();
            _operation = operation;
            DiagnosticsStatusText = T("Preparing the support package…");
            Notify();
        }
        return GenerateAndSaveAsync(operation);
    }

    private async Task GenerateAndSaveAsync(CancellationTokenSource operation)
    {
        DiagnosticsDocument? document = null;
        var saving = false;
        try
        {
            if (operation.IsCancellationRequested) return;
            var result = await client.GenerateDiagnosticsAsync(operation.Token);
            document = result.Document;
            lock (_gate)
            {
                if (!IsCurrent(operation)) return;
                if (EndsSession(result.Outcome)) { EndSession(); return; }
                if (result.Outcome != DeviceReadOutcome.Success || document is not { ByteCount: > 0 })
                {
                    DiagnosticsStatusText = GenerationFailure(result.Outcome);
                    return;
                }
                _package = document;
                DiagnosticsStatusText = T("Choose where to save the support package.");
                Notify();
            }

            operation.Token.ThrowIfCancellationRequested();
            saving = true;
            var saved = await saver.SaveAsync(document, operation.Token);
            lock (_gate)
            {
                if (!IsCurrent(operation)) return;
                DiagnosticsStatusText = saved.Outcome switch
                {
                    ReportSaveOutcome.Saved when !string.IsNullOrEmpty(saved.FileName) => F("Support package saved as {0}.", Path.GetFileName(saved.FileName)),
                    ReportSaveOutcome.Saved => T("Support package saved."),
                    ReportSaveOutcome.Cancelled => T("Support package save cancelled."),
                    _ => T("The support package could not be saved.")
                };
            }
        }
        catch (Exception)
        {
            lock (_gate)
                if (IsCurrent(operation)) DiagnosticsStatusText = saving ? T("The support package could not be saved.") :
                    T("The support package could not be generated.");
        }
        finally
        {
            document?.Dispose();
            lock (_gate)
                if (ReferenceEquals(_package, document)) _package = null;
            Complete(operation);
        }
    }

    private static string GenerationFailure(DeviceReadOutcome outcome) => outcome switch
    {
        DeviceReadOutcome.Success or DeviceReadOutcome.InvalidResponse => T("Core returned an invalid support package."),
        DeviceReadOutcome.TooLarge => T("The support package exceeds the download size limit."),
        _ => T("The support package could not be generated.")
    };

    private bool IsCurrent(CancellationTokenSource operation) =>
        !_disposed && _active && ReferenceEquals(_operation, operation) && !operation.IsCancellationRequested;

    private static bool EndsSession(DeviceReadOutcome outcome) =>
        outcome is DeviceReadOutcome.Unauthenticated or DeviceReadOutcome.UntrustedConnection;

    private void EndSession()
    {
        Reset();
        Notify();
        SessionExpired?.Invoke(this, EventArgs.Empty);
    }

    public void CloseWorkspace()
    {
        lock (_gate)
        {
            if (_disposed) return;
            Reset();
            Notify();
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            Reset();
        }
    }

    private void Reset()
    {
        _active = false;
        var previous = _operation;
        _operation = null;
        previous?.Cancel();
        _package?.Dispose();
        _package = null;
        _selectedAction = null;
        _appliedAction = null;
        _nextBefore = null;
        Rows = [];
        StatusText = DiagnosticsStatusText = string.Empty;
    }

    private void Complete(CancellationTokenSource operation)
    {
        lock (_gate)
        {
            var current = ReferenceEquals(_operation, operation);
            if (current) _operation = null;
            operation.Dispose();
            if (current && !_disposed) Notify();
        }
    }

    private void Notify() => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(null));
}
