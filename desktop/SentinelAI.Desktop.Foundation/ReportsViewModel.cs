using System.ComponentModel;
using System.Globalization;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Foundation;

public enum ReportState { NotGenerated, Generating, Ready, Unavailable }

/// <summary>
/// Explicit Core report generation and native saving. Views see metadata only;
/// this owner erases retained HTML when dates, navigation or the session change.
/// The authentication/composition owner retains both shared service lifetimes.
/// </summary>
public sealed class ReportsViewModel : INotifyPropertyChanged, IDisposable
{
    private readonly object _gate = new();
    private readonly IReportsClient _client;
    private readonly IReportSaveService _saver;
    private readonly TimeProvider _time;
    private readonly ReportDates _securityDates = new();
    private readonly ReportDates _evaluationDates = new();
    private readonly ReportDates _baselineDates = new();
    private ReportKindChoice _selectedKind;
    private SecurityReportDocument? _document;
    private ReportState _state;
    private string _statusText = T("Choose inclusive UTC dates, then generate a security report.");
    private string _errorText = string.Empty;
    private string _saveStatusText = string.Empty;
    private long _generation;
    private Pending? _generatePending;
    private Pending? _savePending;
    private bool _disposed;

    public ReportsViewModel(IReportsClient client, IReportSaveService saveService, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(saveService);
        _client = client;
        _saver = saveService;
        _time = timeProvider ?? TimeProvider.System;
        KindChoices = Array.AsReadOnly(new ReportKindChoice[]
        {
            new(ReportKind.Security, T("Security report")),
            new(ReportKind.PilotExecutive, T("Pilot outcomes – management")),
            new(ReportKind.PilotTechnical, T("Pilot outcomes – technical"))
        });
        _selectedKind = KindChoices[0];
        SetDefaultDatesLocked();
    }

    public event PropertyChangedEventHandler? PropertyChanged;
    public event EventHandler? SessionExpired;

    public IReadOnlyList<ReportKindChoice> KindChoices { get; }
    public ReportKindChoice SelectedKind
    {
        get { lock (_gate) return _selectedKind; }
        set
        {
            lock (_gate)
            {
                if (_disposed || _selectedKind == value || !KindChoices.Contains(value)) return;
                _selectedKind = value;
                ResetLocked(resetDates: false);
                NotifyAll();
            }
        }
    }
    public bool IsPilotReport { get { lock (_gate) return _selectedKind.Kind != ReportKind.Security; } }
    private ReportDates SelectedDates => IsPilotReport ? _evaluationDates : _securityDates;

    public DateTime? FromDate
    {
        get { lock (_gate) return SelectedDates.From; }
        set { lock (_gate) SetDateLocked(ref SelectedDates.From, value); }
    }
    public DateTime? ToDate
    {
        get { lock (_gate) return SelectedDates.To; }
        set { lock (_gate) SetDateLocked(ref SelectedDates.To, value); }
    }
    public DateTime? BaselineFromDate
    {
        get { lock (_gate) return _baselineDates.From; }
        set { lock (_gate) SetDateLocked(ref _baselineDates.From, value); }
    }
    public DateTime? BaselineToDate
    {
        get { lock (_gate) return _baselineDates.To; }
        set { lock (_gate) SetDateLocked(ref _baselineDates.To, value); }
    }
    public ReportState State { get { lock (_gate) return _state; } }
    public bool IsGenerating { get { lock (_gate) return _generatePending is not null; } }
    public bool IsSaving { get { lock (_gate) return _savePending is not null; } }
    public bool IsBusy { get { lock (_gate) return _generatePending is not null || _savePending is not null; } }
    public bool HasReport { get { lock (_gate) return _document is { ByteCount: > 0 }; } }
    public bool CanGenerate { get { lock (_gate) return !_disposed && !IsBusy && TryReadPeriodsLocked(out _, out _); } }
    public bool CanSave { get { lock (_gate) return !_disposed && !IsBusy && _state == ReportState.Ready && HasReport; } }
    public int ByteCount { get { lock (_gate) return _document?.ByteCount ?? 0; } }
    public string PeriodText
    {
        get
        {
            lock (_gate)
            {
                if (_document is not { } document) return string.Empty;
                return document.Baseline is { } baseline
                    ? F("Baseline {0}–{1} UTC · Evaluation {2}–{3} UTC",
                        ReportDateText(baseline.From), ReportDateText(baseline.To), ReportDateText(document.Period.From), ReportDateText(document.Period.To))
                    : document.Period.DisplayText;
            }
        }
    }
    public string SuggestedFileName { get { lock (_gate) return _document?.SuggestedFileName ?? string.Empty; } }
    public string ReportSizeText
    {
        get { lock (_gate) return _document is null ? string.Empty : F("{0} bytes", ByteCount.ToString("N0", CultureInfo.InvariantCulture)); }
    }
    public string StatusText { get { lock (_gate) return _statusText; } }
    public string ErrorText { get { lock (_gate) return _errorText; } }
    public string SaveStatusText { get { lock (_gate) return _saveStatusText; } }
    public string ValidationText
    {
        get
        {
            lock (_gate)
            {
                if (TryReadPeriodsLocked(out _, out _)) return string.Empty;
                return IsPilotReport
                    ? T("Select two ordered, non-overlapping UTC periods of at most 90 days each. The baseline must end before the evaluation starts.")
                    : T("Select ordered inclusive UTC dates, at most 366 days, ending before 9999-12-31.");
            }
        }
    }

    private void SetDateLocked(ref DateTime? field, DateTime? value)
    {
        if (_disposed) return;
        // A DatePicker selects calendar dates, independent of the machine's
        // timezone or the Kind/time component on a programmatic value.
        DateTime? date = value is { } selected ? new DateTime(selected.Year, selected.Month, selected.Day) : null;
        if (field == date) return;
        field = date;
        ResetLocked(resetDates: false);
        NotifyAll();
    }

    public Task GenerateAsync()
    {
        lock (_gate)
        {
            if (_disposed || _savePending is not null) return Task.CompletedTask;
            if (_generatePending is not null) return _generatePending.Task;
            if (!TryReadPeriodsLocked(out var baseline, out var period))
            {
                _errorText = ValidationText;
                NotifyAll();
                return Task.CompletedTask;
            }
            _document?.Dispose();
            _document = null;
            var kind = _selectedKind.Kind;
            var pending = new Pending(++_generation);
            _generatePending = pending;
            _state = ReportState.Generating;
            _statusText = IsPilotReport ? T("Generating the pilot outcomes report through local Core…")
                : T("Generating the security report through local Core…");
            _errorText = string.Empty;
            _saveStatusText = string.Empty;
            NotifyAll();
            _ = GenerateCoreAsync(pending, kind, baseline, period!);
            return pending.Task;
        }
    }

    private async Task GenerateCoreAsync(Pending pending, ReportKind kind, ReportDateRange? baseline, ReportDateRange period)
    {
        SecurityReportDocument? received = null;
        try
        {
            var result = baseline is null ? await _client.GenerateSecurityReportAsync(period, pending.Token)
                : await _client.GeneratePilotReportAsync(kind, baseline, period, pending.Token);
            received = result.Document;
            lock (_gate)
            {
                if (!GenerateCurrent(pending)) return;
                if (result.Outcome == ReportOutcome.Unauthenticated)
                {
                    received?.Dispose();
                    received = null;
                    ExpireLocked();
                    return;
                }
                if (result.Outcome == ReportOutcome.Success && received is not null &&
                    received.Kind == kind && received.Baseline == baseline && received.Period == period &&
                    received.ByteCount is > 0 and <= SecurityReportDocument.MaximumBytes)
                {
                    _document = received;
                    received = null;
                    _state = ReportState.Ready;
                    _statusText = T("Report generated. Save HTML to choose a destination.");
                    _errorText = string.Empty;
                }
                else SetFailureLocked(result.Outcome);
                NotifyAll();
            }
        }
        catch (Exception)
        {
            lock (_gate)
                if (GenerateCurrent(pending)) { SetFailureLocked(ReportOutcome.Unavailable); NotifyAll(); }
        }
        finally
        {
            // Includes canceled generations whose transport ignored cancellation.
            received?.Dispose();
            lock (_gate)
            {
                if (ReferenceEquals(_generatePending, pending)) _generatePending = null;
                pending.Complete();
                if (!_disposed) Notify(nameof(IsGenerating), nameof(IsBusy), nameof(CanGenerate), nameof(CanSave));
            }
        }
    }

    public Task SaveAsync()
    {
        lock (_gate)
        {
            if (_disposed || _generatePending is not null) return Task.CompletedTask;
            if (_savePending is not null) return _savePending.Task;
            if (!CanSave) return Task.CompletedTask;
            var pending = new Pending(++_generation);
            _savePending = pending;
            _saveStatusText = T("Choose a destination for the generated HTML report.");
            _errorText = string.Empty;
            NotifyAll();
            // Pass ownership by reference, without copying HTML before the
            // destination dialog. Clear disposes this same object immediately.
            _ = SaveCoreAsync(pending, _document!);
            return pending.Task;
        }
    }

    private async Task SaveCoreAsync(Pending pending, SecurityReportDocument document)
    {
        try
        {
            var result = await _saver.SaveAsync(document, pending.Token);
            lock (_gate)
            {
                if (!SaveCurrent(pending, document)) return;
                switch (result.Outcome)
                {
                    case ReportSaveOutcome.Saved:
                        _saveStatusText = string.IsNullOrEmpty(result.FileName) ? T("Report saved.") : F("Report saved as {0}.", result.FileName);
                        break;
                    case ReportSaveOutcome.Cancelled:
                        _saveStatusText = T("Save cancelled. The generated report remains available.");
                        break;
                    default:
                        SetSaveFailureLocked();
                        break;
                }
                NotifyAll();
            }
        }
        catch (Exception)
        {
            lock (_gate)
                if (SaveCurrent(pending, document)) { SetSaveFailureLocked(); NotifyAll(); }
        }
        finally
        {
            lock (_gate)
            {
                if (ReferenceEquals(_savePending, pending)) _savePending = null;
                pending.Complete();
                if (!_disposed) Notify(nameof(IsSaving), nameof(IsBusy), nameof(CanGenerate), nameof(CanSave));
            }
        }
    }

    private bool GenerateCurrent(Pending pending) => !_disposed && pending.Generation == _generation &&
        ReferenceEquals(_generatePending, pending) && !pending.Token.IsCancellationRequested;
    private bool SaveCurrent(Pending pending, SecurityReportDocument document) => !_disposed && pending.Generation == _generation &&
        ReferenceEquals(_savePending, pending) && ReferenceEquals(_document, document) && !pending.Token.IsCancellationRequested;

    private bool TryReadPeriodsLocked(out ReportDateRange? baseline, out ReportDateRange? period)
    {
        period = SelectedDates.ReadPeriod();
        baseline = IsPilotReport ? _baselineDates.ReadPeriod() : null;
        return IsPilotReport ? ReportDateRange.AreValidPilotPeriods(baseline, period) : period is { IsValid: true };
    }

    private static string ReportDateText(DateOnly date) => date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    private void SetFailureLocked(ReportOutcome outcome)
    {
        _state = ReportState.Unavailable;
        _statusText = T("The report was not generated.");
        _errorText = outcome switch
        {
            ReportOutcome.CapacityExceeded => T("The report exceeds Core's supported dataset or output capacity."),
            ReportOutcome.TooLarge => T("The report exceeds the supported download size. Choose a shorter period."),
            ReportOutcome.UntrustedConnection => T("The local Core connection could not be trusted."),
            ReportOutcome.Unsupported => T("This Core version does not provide pilot outcomes reports."),
            ReportOutcome.InvalidResponse or ReportOutcome.Success => IsPilotReport ? T("Core returned an invalid pilot outcomes report.")
                : T("Core returned an invalid security report."),
            ReportOutcome.InvalidPeriod => IsPilotReport
                ? T("Core rejected the pilot periods. Choose an earlier baseline and two non-overlapping UTC periods of at most 90 days each.")
                : T("Core rejected the report period. Choose ordered inclusive UTC dates of at most 366 days."),
            _ => T("Local Core is unavailable. Restore Core, then generate the report again.")
        };
    }
    private void SetSaveFailureLocked()
    {
        _saveStatusText = T("The report was not saved.");
        _errorText = T("The report could not be saved. Choose a destination and try again.");
    }
    private void SetDefaultDatesLocked()
    {
        var today = DateOnly.FromDateTime(_time.GetUtcNow().UtcDateTime);
        var thisMonth = new DateOnly(today.Year, today.Month, 1);
        var last = thisMonth == DateOnly.MinValue ? (DateOnly?)null : thisMonth.AddDays(-1);
        _securityDates.Set(last is { } end ? new DateOnly(end.Year, end.Month, 1) : null, last);
        var hasTwoWeeks = today.DayNumber >= 14;
        _baselineDates.Set(hasTwoWeeks ? today.AddDays(-14) : null, hasTwoWeeks ? today.AddDays(-8) : null);
        _evaluationDates.Set(hasTwoWeeks ? today.AddDays(-7) : null, hasTwoWeeks ? today.AddDays(-1) : null);
    }
    private void ResetLocked(bool resetDates)
    {
        _generation++;
        _generatePending?.Cancel();
        _savePending?.Cancel();
        _generatePending = null;
        _savePending = null;
        _document?.Dispose();
        _document = null;
        if (resetDates)
        {
            _selectedKind = KindChoices[0];
            SetDefaultDatesLocked();
        }
        _state = ReportState.NotGenerated;
        _statusText = IsPilotReport ? T("Choose the baseline and evaluation periods, then generate a pilot outcomes report.")
            : T("Choose inclusive UTC dates, then generate a security report.");
        _errorText = string.Empty;
        _saveStatusText = string.Empty;
    }
    private void ExpireLocked()
    {
        ResetLocked(resetDates: true);
        NotifyAll();
        SessionExpired?.Invoke(this, EventArgs.Empty);
    }
    public void Clear()
    {
        lock (_gate)
        {
            if (_disposed) return;
            ResetLocked(resetDates: true);
            NotifyAll();
        }
    }
    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            ResetLocked(resetDates: true);
        }
    }
    private void NotifyAll() => Notify(nameof(SelectedKind), nameof(IsPilotReport), nameof(BaselineFromDate), nameof(BaselineToDate),
        nameof(FromDate), nameof(ToDate), nameof(State), nameof(IsGenerating),
        nameof(IsSaving), nameof(IsBusy), nameof(CanGenerate), nameof(CanSave), nameof(HasReport), nameof(ByteCount),
        nameof(PeriodText), nameof(SuggestedFileName), nameof(ReportSizeText), nameof(StatusText), nameof(ErrorText),
        nameof(ValidationText), nameof(SaveStatusText));
    private void Notify(params string[] properties)
    {
        foreach (var property in properties) PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(property));
    }

    private sealed class ReportDates
    {
        internal DateTime? From;
        internal DateTime? To;

        internal void Set(DateOnly? from, DateOnly? to)
        {
            From = from?.ToDateTime(TimeOnly.MinValue);
            To = to?.ToDateTime(TimeOnly.MinValue);
        }

        internal ReportDateRange? ReadPeriod() => From is { } from && To is { } to
            ? new ReportDateRange(DateOnly.FromDateTime(from), DateOnly.FromDateTime(to)) : null;
    }

    private sealed class Pending
    {
        private readonly CancellationTokenSource _cancellation = new();
        private readonly TaskCompletionSource _completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Pending(long generation) { Generation = generation; Token = _cancellation.Token; }
        internal long Generation { get; }
        internal CancellationToken Token { get; }
        internal Task Task => _completion.Task;
        internal void Cancel() => _cancellation.Cancel();
        internal void Complete() { _cancellation.Dispose(); _completion.TrySetResult(); }
    }
}
