using System.ComponentModel;
using SentinelAI.Contracts.DefenderDetections;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Foundation;

public sealed record DefenderAlertRow(Guid AlertId, string RuleId, string AlertText, string ObservationText);

public sealed partial class DefenderDetectionsViewModel
{
    private Guid? _timelineDetectionId;
    private DefenderDetectionTimeline? _timeline;
    private DefenderHistoryState _timelineState;
    private CancellationTokenSource? _timelineOperation;
    private string _caseFeedback = string.Empty;

    public Guid? TimelineDetectionId { get { lock (_gate) return _timelineDetectionId; } }
    public bool HasTimelineSelection => TimelineDetectionId is not null;
    public string TimelineTitle => TimelineDetectionId is { } id ? F("Detection {0}", id.ToString("D")) : string.Empty;
    public bool CanPreviousTimelinePage { get { lock (_gate) return _timelineOperation is null && _timeline is { Offset: > 0 }; } }
    public bool CanNextTimelinePage
    {
        get
        {
            lock (_gate) return _timelineOperation is null && _timeline is { } timeline &&
                                timeline.Offset + timeline.Events.Count < timeline.TotalCount;
        }
    }

    public bool ShowCreateCase { get { lock (_gate) return _timeline is { TotalCount: > 0, Case: null }; } }
    public bool CanCreateCase { get { lock (_gate) return ShowCreateCase && _timelineOperation is null; } }
    public Guid? ResponseCaseId { get { lock (_gate) return _timeline?.Case?.CaseId; } }
    public string CaseFeedback { get { lock (_gate) return _caseFeedback; } }

    public string CaseText
    {
        get
        {
            lock (_gate) return _timeline?.Case is { } responseCase
                ? F("Response case {0} · created {1}", responseCase.CaseId.ToString("D"), Format(responseCase.CreatedUtc))
                : string.Empty;
        }
    }

    public string TimelineStatus
    {
        get
        {
            lock (_gate) return _timelineState switch
            {
                DefenderHistoryState.Loading => T("Reading Defender detection timeline…"),
                DefenderHistoryState.NotFound => T("This detection is no longer available. Refresh Defender history."),
                DefenderHistoryState.Unavailable => T("The Defender detection timeline is unavailable. Reopen the timeline to try again."),
                DefenderHistoryState.Ready when _timeline is { TotalCount: 0 } => T("No retained events remain for this detection."),
                DefenderHistoryState.Ready when _timeline is { Events.Count: 0 } => T("No retained events remain on this page."),
                _ => string.Empty
            };
        }
    }

    public string TimelinePageText
    {
        get
        {
            lock (_gate) return _timeline is not { } timeline ? string.Empty : F("Events {0}–{1} of {2}",
                timeline.Events.Count == 0 ? 0 : timeline.Offset + 1, timeline.Offset + timeline.Events.Count, timeline.TotalCount);
        }
    }

    public IReadOnlyList<DefenderDetectionRow> TimelineEvents
    {
        get { lock (_gate) return _timeline?.Events.Select(item => ToRow(item)).ToArray() ?? []; }
    }

    public IReadOnlyList<DefenderAlertRow> RelatedAlerts
    {
        get
        {
            lock (_gate) return _timeline?.Alerts.Select(alert => new DefenderAlertRow(alert.AlertId, alert.RuleId,
                F("{0} · {1} · alert {2}", alert.RuleId, AlertRow.Label(alert.Status), alert.AlertId.ToString("D")),
                F("Latest alert observation {0}", Format(alert.LastObservedUtc)))).ToArray() ?? [];
        }
    }

    public string RelatedAlertsStatus
    {
        get
        {
            lock (_gate) return _timeline switch
            {
                { Alerts.Count: 0 } => T("No tracked alert currently names this detection."),
                not null => T("Tracked alerts that name this detection"),
                _ => string.Empty
            };
        }
    }

    public Task OpenTimelineAsync(Guid detectionId)
    {
        lock (_gate)
        {
            if (_disposed || _responseClient is null || _endpointId is not { } endpoint || detectionId == Guid.Empty ||
                _value?.Detections.Any(item => item.DetectionId == detectionId) != true)
                return Task.CompletedTask;
            if (_timelineOperation is not null && _timelineDetectionId == detectionId) return Task.CompletedTask;
            return BeginTimelineRead(endpoint, detectionId, 0);
        }
    }

    public Task PreviousTimelinePageAsync()
    {
        lock (_gate) return CanPreviousTimelinePage && _timeline is { } timeline
            ? BeginTimelineRead(timeline.EndpointId, timeline.DetectionId, Math.Max(0, timeline.Offset - PageSize))
            : Task.CompletedTask;
    }

    public Task NextTimelinePageAsync()
    {
        lock (_gate) return CanNextTimelinePage && _timeline is { } timeline
            ? BeginTimelineRead(timeline.EndpointId, timeline.DetectionId, timeline.Offset + PageSize) : Task.CompletedTask;
    }

    private Task BeginTimelineRead(Guid endpointId, Guid detectionId, int offset)
    {
        CloseTimelineLocked();
        _timelineState = DefenderHistoryState.Loading;
        _timelineDetectionId = detectionId;
        var operation = _timelineOperation = new CancellationTokenSource();
        return ReadTimelineAsync(endpointId, detectionId, offset, operation);
    }

    private async Task ReadTimelineAsync(Guid endpointId, Guid detectionId, int offset, CancellationTokenSource operation)
    {
        using (operation)
        {
            NotifyTimeline();
            if (_timelineOperation != operation) return;
            DeviceReadResult<DefenderDetectionTimeline> result;
            try { result = await _responseClient!.GetDefenderTimelineAsync(endpointId, detectionId, offset, PageSize, operation.Token); }
            catch (Exception) { result = new(DeviceReadOutcome.Unavailable); }
            bool connectionFailure;
            lock (_gate)
            {
                if (_disposed || _timelineOperation != operation) return;
                _timelineOperation = null;
                connectionFailure = ClearOnTimelineConnectionFailure(result.Outcome, endpointId);
                if (!connectionFailure)
                {
                    _timeline = result is { Outcome: DeviceReadOutcome.Success, Value: { } timeline } &&
                                timeline.EndpointId == endpointId && timeline.DetectionId == detectionId &&
                                timeline.Offset == offset && timeline.Limit == PageSize ? timeline : null;
                    _timelineState = _timeline is not null ? DefenderHistoryState.Ready : result.Outcome == DeviceReadOutcome.NotFound
                        ? DefenderHistoryState.NotFound : DefenderHistoryState.Unavailable;
                }
            }
            PublishTimelineResult(connectionFailure, result.Outcome);
        }
    }

    public Task CreateResponseCaseAsync()
    {
        lock (_gate)
        {
            if (_disposed || !CanCreateCase || _timeline is not { } timeline) return Task.CompletedTask;
            _caseFeedback = T("Creating response case…");
            var operation = _timelineOperation = new CancellationTokenSource();
            return CreateCaseAsync(timeline, operation);
        }
    }

    private async Task CreateCaseAsync(DefenderDetectionTimeline timeline, CancellationTokenSource operation)
    {
        using (operation)
        {
            NotifyTimeline();
            if (_timelineOperation != operation) return;
            DeviceReadResult<DefenderCaseReference> result;
            try { result = await _responseClient!.CreateDefenderCaseAsync(timeline.EndpointId, timeline.DetectionId, operation.Token); }
            catch (Exception) { result = new(DeviceReadOutcome.Unavailable); }
            bool connectionFailure;
            lock (_gate)
            {
                if (_disposed || _timelineOperation != operation) return;
                _timelineOperation = null;
                connectionFailure = ClearOnTimelineConnectionFailure(result.Outcome, timeline.EndpointId);
                if (!connectionFailure)
                {
                    if (result is { Outcome: DeviceReadOutcome.Success, Value: { } responseCase } && responseCase.CaseId != Guid.Empty)
                    {
                        _timeline = timeline with { Case = responseCase };
                        _caseFeedback = string.Empty;
                    }
                    else _caseFeedback = result.Outcome switch
                    {
                        DeviceReadOutcome.NotFound => T("This detection is no longer available. Refresh Defender history."),
                        DeviceReadOutcome.TooLarge => T("Core could not accept another response case."),
                        _ => T("Core did not confirm the response case. Try again or reopen the timeline.")
                    };
                }
            }
            PublishTimelineResult(connectionFailure, result.Outcome);
        }
    }

    public void CloseTimeline()
    {
        lock (_gate)
        {
            if (_disposed) return;
            CloseTimelineLocked();
        }
        NotifyTimeline();
    }

    private void CloseTimelineLocked()
    {
        var operation = _timelineOperation;
        _timelineOperation = null;
        _timelineDetectionId = null;
        _timeline = null;
        _timelineState = DefenderHistoryState.None;
        _caseFeedback = string.Empty;
        operation?.Cancel();
    }

    private bool ClearOnTimelineConnectionFailure(DeviceReadOutcome outcome, Guid endpointId)
    {
        if (outcome is not (DeviceReadOutcome.Unauthenticated or DeviceReadOutcome.UntrustedConnection)) return false;
        ClearLocked();
        if (outcome == DeviceReadOutcome.UntrustedConnection)
        {
            _endpointId = endpointId;
            _outcome = outcome;
            _state = DefenderHistoryState.Unavailable;
        }
        return true;
    }

    private void PublishTimelineResult(bool connectionFailure, DeviceReadOutcome outcome)
    {
        if (connectionFailure) NotifyAll();
        else NotifyTimeline();
        if (outcome == DeviceReadOutcome.Unauthenticated) SessionExpired?.Invoke(this, EventArgs.Empty);
    }

    private void NotifyTimeline()
    {
        foreach (var name in new[] { nameof(TimelineDetectionId), nameof(HasTimelineSelection), nameof(TimelineTitle), nameof(TimelineStatus),
                     nameof(TimelineEvents), nameof(TimelinePageText), nameof(CanPreviousTimelinePage), nameof(CanNextTimelinePage),
                     nameof(RelatedAlerts), nameof(RelatedAlertsStatus), nameof(ShowCreateCase), nameof(CanCreateCase), nameof(ResponseCaseId),
                     nameof(CaseText), nameof(CaseFeedback) })
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }
}
