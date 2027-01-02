using System.ComponentModel;
using System.Globalization;
using System.Runtime.CompilerServices;
using SentinelAI.Contracts.ResponseCases;
using SentinelAI.Contracts.SecurityEvents;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Foundation;

public sealed record ResponseCaseOption(string Code, string Label);
public sealed record ResponseCaseRow(ResponseCaseSummary Case, string StatusText, string DueText, string TasksText, string SlaText = "");
public sealed record ResponseTaskRow(ResponseTask Task, string StatusText, string DueText);
public sealed record ResponseLinkRow(ResponseCaseLink Link, string KindText);

public sealed partial class ResponseCasesViewModel(IResponseCasesClient client) : INotifyPropertyChanged, IDisposable
{
    private readonly IResponseCasesClient _client = client;
    private readonly object _gate = new();
    private bool _active;
    private bool _disposed;
    private bool _writing;
    private bool _needsReload;
    private CancellationTokenSource? _operation;
    private string _statusText = string.Empty;
    private string _query = string.Empty;
    private string? _filterStatus;
    private bool _overdueOnly;
    private ResponseCasesQuery _appliedQuery = new(Queue: "all");
    private ResponseCasePage? _page;
    private IReadOnlyList<ResponseCaseRow> _cases = [];
    private Guid? _caseId;
    private ResponseCaseDetail? _detail;
    private IReadOnlyList<ResponseTaskRow> _tasks = [];
    private IReadOnlyList<ResponseLinkRow> _links = [];
    private bool _editingCase;
    private Guid? _createId;
    private ResponseCaseCreate? _pendingCreate;
    private string _caseTitle = string.Empty;
    private string _caseOwner = string.Empty;
    private DateTime? _caseDueDate;
    private string _caseStatus = "open";
    private bool _editingTask;
    private Guid? _taskId;
    private string _taskTitle = string.Empty;
    private string _taskOwner = string.Empty;
    private DateTime? _taskDueDate;
    private string _taskStatus = "todo";
    private string _commentText = string.Empty;
    private string _linkKind = "endpoint";
    private string _linkTarget = string.Empty;

    public event PropertyChangedEventHandler? PropertyChanged;
    public event EventHandler? SessionExpired;

    public IReadOnlyList<ResponseCaseOption> FilterStatuses { get; } = Array.AsReadOnly(new ResponseCaseOption[]
    {
        new(string.Empty, T("All statuses")), new("open", T("Open")), new("inProgress", T("In progress")),
        new("waiting", T("Waiting")), new("resolved", T("Resolved")), new("closed", T("Closed"))
    });
    public IReadOnlyList<ResponseCaseOption> CaseStatuses { get; } = Array.AsReadOnly(new ResponseCaseOption[]
    {
        new("open", T("Open")), new("inProgress", T("In progress")),
        new("waiting", T("Waiting")), new("resolved", T("Resolved")), new("closed", T("Closed"))
    });
    public IReadOnlyList<ResponseCaseOption> TaskStatuses { get; } = Array.AsReadOnly(new ResponseCaseOption[]
    {
        new("todo", T("To do")), new("inProgress", T("In progress")), new("done", T("Done"))
    });
    public IReadOnlyList<ResponseCaseOption> LinkKinds { get; } = Array.AsReadOnly(new ResponseCaseOption[]
    {
        new("endpoint", T("Computer")), new("alert", T("Alert")), new("risk", T("Risk record"))
    });

    public string Query { get => _query; set => Edit(ref _query, value ?? string.Empty, ShowsList); }
    public string FilterStatus
    {
        get => _filterStatus ?? string.Empty;
        set
        {
            if (string.IsNullOrEmpty(value) || ResponseCaseContract.IsCaseStatus(value))
                Edit(ref _filterStatus, string.IsNullOrEmpty(value) ? null : value, ShowsList);
        }
    }
    public bool OverdueOnly { get => _overdueOnly; set => Edit(ref _overdueOnly, value, ShowsList); }
    public string CaseTitle { get => _caseTitle; set => Edit(ref _caseTitle, value ?? string.Empty, CanEditCaseFields); }
    public string CaseOwner { get => _caseOwner; set => Edit(ref _caseOwner, value ?? string.Empty, CanEditCaseFields); }
    public DateTime? CaseDueDate { get => _caseDueDate; set => Edit(ref _caseDueDate, value, CanEditCaseFields); }
    public string CaseStatus
    {
        get => _caseStatus;
        set { if (ResponseCaseContract.IsCaseStatus(value)) Edit(ref _caseStatus, value, CanEditCaseFields); }
    }
    public string TaskTitle { get => _taskTitle; set => Edit(ref _taskTitle, value ?? string.Empty, IsEditingTask); }
    public string TaskOwner { get => _taskOwner; set => Edit(ref _taskOwner, value ?? string.Empty, IsEditingTask); }
    public DateTime? TaskDueDate { get => _taskDueDate; set => Edit(ref _taskDueDate, value, IsEditingTask); }
    public string TaskStatus
    {
        get => _taskStatus;
        set { if (ResponseCaseContract.IsTaskStatus(value)) Edit(ref _taskStatus, value, IsEditingTask); }
    }
    public string CommentText { get => _commentText; set => Edit(ref _commentText, value ?? string.Empty, HasDetail); }
    public string LinkKind
    {
        get => _linkKind;
        set { if (ResponseCaseContract.IsLinkKind(value)) Edit(ref _linkKind, value, HasDetail); }
    }
    public string LinkTarget { get => _linkTarget; set => Edit(ref _linkTarget, value ?? string.Empty, HasDetail); }

    public IReadOnlyList<ResponseCaseRow> Cases { get { lock (_gate) return _cases; } }
    public ResponseCaseDetail? Detail { get { lock (_gate) return _detail; } }
    public IReadOnlyList<ResponseTaskRow> Tasks { get { lock (_gate) return _tasks; } }
    public IReadOnlyList<ResponseLinkRow> Links { get { lock (_gate) return _links; } }
    public bool IsDetailOpen { get { lock (_gate) return _caseId.HasValue || _createId.HasValue; } }
    public bool ShowsList => !IsDetailOpen;
    public bool HasDetail => Detail is not null;
    public bool IsCreating { get { lock (_gate) return _createId.HasValue; } }
    public bool IsEditingCase { get { lock (_gate) return _editingCase; } }
    public bool IsEditingTask { get { lock (_gate) return _editingTask; } }
    public bool IsBusy { get { lock (_gate) return _operation is not null; } }
    public bool NeedsReload { get { lock (_gate) return _needsReload; } }
    public bool CanWrite { get { lock (_gate) return _active && !IsBusy && !NeedsReload && HasDetail; } }
    public bool CanCreate { get { lock (_gate) return _active && !IsBusy && ShowsList; } }
    public bool CanSaveCase { get { lock (_gate) return IsEditingCase && !IsBusy && (IsCreating || CanWrite); } }
    public bool CanEditCaseFields { get { lock (_gate) return IsEditingCase && !IsBusy && _pendingCreate is null; } }
    public bool CanSaveTask { get { lock (_gate) return IsEditingTask && CanWrite; } }
    public bool CanReload { get { lock (_gate) return _caseId.HasValue && !IsBusy; } }
    public bool CanPrevious { get { lock (_gate) return ShowsList && !IsBusy && _page is { Offset: > 0 }; } }
    public bool CanNext { get { lock (_gate) return ShowsList && !IsBusy && _page is { } page && page.Offset + page.Limit < page.Total; } }
    public string StatusText { get { lock (_gate) return _statusText; } }

    public string PageText
    {
        get
        {
            lock (_gate) return _page is { Items.Count: > 0 } page
                ? F("Cases {0}–{1} of {2}", page.Offset + 1, page.Offset + page.Items.Count, page.Total) : string.Empty;
        }
    }

    public string CaseStatusText => Detail is { } detail ? CaseStatusLabel(detail.Case.Status) : string.Empty;
    public string CaseDueText => Detail is { } detail ? CaseDueLabel(detail.Case, detail.Today) : string.Empty;
    public string CaseTasksText => Detail is { } detail ? TasksText(detail.Case) : string.Empty;
    public string CaseMetadataText => Detail is { } detail
        ? F("ID {0} · created {1} by {2} · updated {3} · version {4}", detail.Case.CaseId.ToString("D"), Timestamp(detail.Case.CreatedUtc),
            detail.CreatedBy, Timestamp(detail.Case.UpdatedUtc), detail.Case.Version) : string.Empty;
    public string DefenderEndpointText => Detail?.Defender is { } origin
        ? F("Endpoint ID · {0}", origin.EndpointId.ToString("D")) : string.Empty;
    public string DefenderDetectionText => Detail?.Defender is { } origin
        ? F("Detection ID · {0}", origin.DetectionId.ToString("D")) : string.Empty;

    public Task RefreshAsync()
    {
        lock (_gate)
        {
            if (_disposed || IsBusy || IsDetailOpen) return Task.CompletedTask;
            _active = true;
            return ReadListAsync(_appliedQuery with { Offset = 0 });
        }
    }

    public Task ApplyFiltersAsync()
    {
        lock (_gate)
        {
            if (!_active || IsBusy || IsDetailOpen) return Task.CompletedTask;
            var query = _query.Trim();
            if (!ResponseCaseContract.IsQuery(query))
            {
                Feedback(T("Enter a valid response case search."));
                return Task.CompletedTask;
            }
            _query = query;
            return ReadListAsync(new(query, _filterStatus, _overdueOnly ? true : null, Priority: _filterPriority, Queue: _queue));
        }
    }

    public Task PreviousAsync()
    {
        lock (_gate) return CanPrevious
            ? ReadListAsync(_appliedQuery with { Offset = Math.Max(0, _page!.Offset - _page.Limit) }) : Task.CompletedTask;
    }

    public Task NextAsync()
    {
        lock (_gate) return CanNext
            ? ReadListAsync(_appliedQuery with { Offset = _page!.Offset + _page.Limit }) : Task.CompletedTask;
    }

    public Task OpenCaseAsync(Guid caseId)
    {
        lock (_gate)
        {
            if (_disposed || _writing || caseId == Guid.Empty) return Task.CompletedTask;
            AbortOperation();
            ResetSelection();
            _active = true;
            _caseId = caseId;
            return ReadCaseAsync(caseId, preserveDrafts: false);
        }
    }

    public Task ReloadCaseAsync()
    {
        lock (_gate) return CanReload && _caseId is { } id ? ReadCaseAsync(id, preserveDrafts: true) : Task.CompletedTask;
    }

    public void CloseDetail()
    {
        lock (_gate)
        {
            if (!_active || _writing || !IsDetailOpen) return;
            AbortOperation();
            ResetSelection();
            Feedback(string.Empty);
        }
    }

    public void BeginCreate()
    {
        lock (_gate)
        {
            if (!CanCreate) return;
            ResetSelection();
            _createId = Guid.NewGuid();
            _editingCase = true;
            Feedback(string.Empty);
        }
    }

    public void BeginEditCase()
    {
        lock (_gate)
        {
            if (!CanWrite || _editingCase || _editingTask || _detail is not { Case: var value }) return;
            _caseTitle = value.Title;
            _caseOwner = value.Owner ?? string.Empty;
            _caseDueDate = value.DueDate?.ToDateTime(TimeOnly.MinValue);
            _caseStatus = value.Status;
            var ticket = value.Ticket ?? TicketFields.Default;
            _priority = ticket.Priority;
            _description = ticket.Description;
            _tags = ticket.Tags;
            _dueTime = ticket.DueTimeUtc ?? "";
            _editingCase = true;
            Feedback(string.Empty);
        }
    }

    public void CancelCaseEdit()
    {
        lock (_gate)
        {
            if (!_editingCase || IsBusy) return;
            ResetCaseEditor();
            Feedback(string.Empty);
        }
    }

    public Task SaveCaseAsync()
    {
        lock (_gate)
        {
            if (!CanSaveCase) return Task.CompletedTask;
            var title = _caseTitle.Trim();
            var owner = OptionalOwner(_caseOwner);
            if (!ValidTitleAndOwner(title, owner)) return InvalidTitle();
            var ticket = new TicketFields(_priority, _description.Trim(), _tags.Trim(), OptionalOwner(_dueTime));
            if (!ResponseCaseContract.ValidTicket(ticket, Day(_caseDueDate)))
            {
                Feedback(T("Check the description, tags and UTC time. A time requires a due date."));
                return Task.CompletedTask;
            }
            var input = new ResponseCaseInput(title, owner, Day(_caseDueDate), _caseStatus, ticket);
            if (_createId is { } id)
            {
                var write = _pendingCreate ?? new(id, input);
                return WriteCaseAsync(id, token => _client.CreateResponseCaseAsync(write, token), ResetCaseEditor, retryCreate: write);
            }
            var current = _detail!.Case;
            return WriteCaseAsync(current.CaseId, token => _client.UpdateResponseCaseAsync(current.CaseId, new(current.Version, input), token), ResetCaseEditor,
                expectedVersion: current.Version);
        }
    }

    public void BeginTask()
    {
        lock (_gate)
        {
            if (!CanWrite || _editingCase || _editingTask) return;
            ResetTaskEditor();
            _editingTask = true;
            Feedback(string.Empty);
        }
    }

    public void OpenTask(Guid taskId)
    {
        lock (_gate)
        {
            if (!CanWrite || _editingCase || _editingTask || _detail!.Tasks.FirstOrDefault(task => task.TaskId == taskId) is not { } value) return;
            _taskId = value.TaskId;
            _taskTitle = value.Title;
            _taskOwner = value.Owner ?? string.Empty;
            _taskDueDate = value.DueDate?.ToDateTime(TimeOnly.MinValue);
            _taskStatus = value.Status;
            _editingTask = true;
            Feedback(string.Empty);
        }
    }

    public void CancelTaskEdit()
    {
        lock (_gate)
        {
            if (!_editingTask || IsBusy) return;
            ResetTaskEditor();
            Feedback(string.Empty);
        }
    }

    public Task SaveTaskAsync()
    {
        lock (_gate)
        {
            if (!CanSaveTask) return Task.CompletedTask;
            var title = _taskTitle.Trim();
            var owner = OptionalOwner(_taskOwner);
            if (!ValidTitleAndOwner(title, owner)) return InvalidTitle();
            var current = _detail!.Case;
            var input = new ResponseTaskWrite(current.Version, new(title, owner, Day(_taskDueDate), _taskStatus));
            var taskId = _taskId;
            return WriteCaseAsync(current.CaseId, token => taskId is { } id
                ? _client.UpdateResponseTaskAsync(current.CaseId, id, input, token)
                : _client.CreateResponseTaskAsync(current.CaseId, input, token), ResetTaskEditor, expectedVersion: current.Version);
        }
    }

    public Task AddCommentAsync()
    {
        lock (_gate)
        {
            if (!CanWrite) return Task.CompletedTask;
            var text = _commentText.Trim();
            if (!ResponseCaseContract.IsComment(text))
            {
                Feedback(T("Enter a comment within the character limit."));
                return Task.CompletedTask;
            }
            var current = _detail!.Case;
            return WriteCaseAsync(current.CaseId, token => _client.AddResponseCommentAsync(current.CaseId, new(current.Version, text), token),
                () => _commentText = string.Empty, expectedVersion: current.Version);
        }
    }

    public Task SetLinkAsync()
    {
        lock (_gate)
        {
            if (!CanWrite) return Task.CompletedTask;
            if (!Guid.TryParseExact(_linkTarget.Trim(), "D", out var id) || id == Guid.Empty)
            {
                Feedback(T("Enter a valid linked record ID."));
                return Task.CompletedTask;
            }
            return WriteLinkAsync(_linkKind, id, linked: true, () => _linkTarget = string.Empty);
        }
    }

    public Task RemoveLinkAsync(ResponseCaseLink link)
    {
        lock (_gate) return CanWrite && _detail!.Links.Contains(link)
            ? WriteLinkAsync(link.Kind, link.TargetId, linked: false, () => { }) : Task.CompletedTask;
    }

    private Task WriteLinkAsync(string kind, Guid targetId, bool linked, Action complete)
    {
        var current = _detail!.Case;
        return WriteCaseAsync(current.CaseId, token => _client.SetResponseLinkAsync(current.CaseId, new(current.Version, kind, targetId, linked), token), complete,
            expectedVersion: current.Version);
    }

    private Task ReadListAsync(ResponseCasesQuery query)
    {
        _appliedQuery = query;
        _page = null;
        _cases = [];
        return RunAsync(T("Reading response cases…"), false, token => _client.GetResponseCasesAsync(query, token), result =>
        {
            if (result is { Outcome: ResponseCasesOutcome.Success, Value: { } page } && page.Offset == query.Offset && page.Limit == query.Limit)
            {
                _page = page;
                _cases = Array.AsReadOnly(page.Items.Select(item => new ResponseCaseRow(item, CaseStatusLabel(item.Status), CaseDueLabel(item, page.Today),
                    TasksText(item), SlaLabel(item.Sla))).ToArray());
                if (page.Items.Count == 0) _statusText = page.Total == 0 ? T("No response cases match these filters.") : T("No response cases on this page.");
            }
            else _statusText = ReadProblem(result.Outcome);
        });
    }

    private Task ReadCaseAsync(Guid id, bool preserveDrafts) => RunAsync(T("Reading response case…"), false,
        token => ReadCaseWorkspaceAsync(id, token), result =>
        {
            if (result is { Outcome: ResponseCasesOutcome.Success, Value: { } workspace } && workspace.Detail.Case.CaseId == id)
            {
                PublishDetail(workspace.Detail);
                PublishVerification(workspace.Verification);
                _needsReload = false;
                if (preserveDrafts && (_editingCase || _editingTask || _commentText.Length > 0 || _linkTarget.Length > 0))
                    _statusText = T("Reloaded. Review your draft against the current case before saving.");
            }
            else
            {
                _needsReload = true;
                PublishVerification(null);
                _statusText = ReadProblem(result.Outcome);
            }
        });

    private Task WriteCaseAsync(Guid id, Func<CancellationToken, Task<ResponseCasesResult<ResponseCaseDetail>>> request, Action complete,
        long? expectedVersion = null, ResponseCaseCreate? retryCreate = null) => RunAsync(T("Saving response case…"), true,
        token => WriteCaseWorkspaceAsync(id, request, expectedVersion, token), result =>
        {
            if (result is { Outcome: ResponseCasesOutcome.Success, Value: { } workspace })
            {
                _caseId = id;
                PublishDetail(workspace.Detail);
                PublishVerification(workspace.Verification);
                complete();
            }
            else ReportCaseWriteFailure(result.Outcome, retryCreate);
        });

    private void ReportCaseWriteFailure(ResponseCasesOutcome outcome, ResponseCaseCreate? retryCreate = null)
    {
        _statusText = outcome switch
        {
            ResponseCasesOutcome.Conflict when retryCreate is null => T("The response case changed. Reload it before saving again."),
            ResponseCasesOutcome.Rejected or ResponseCasesOutcome.Conflict => T("The response case could not be saved. Check the fields, linked record and case limits."),
            ResponseCasesOutcome.NotFound => T("This response case was not found."),
            _ when retryCreate is not null => T("Core did not confirm creation. Retry with the same case ID."),
            _ => T("Core did not confirm the save. Reload the case before trying again.")
        };
        if (retryCreate is null)
        {
            _needsReload = outcome != ResponseCasesOutcome.Rejected;
            if (_needsReload) PublishVerification(null);
        }
        else if (outcome is ResponseCasesOutcome.Success or ResponseCasesOutcome.Unavailable or ResponseCasesOutcome.InvalidResponse)
            _pendingCreate = retryCreate;
    }

    private async Task RunAsync<TValue>(string activity, bool writing, Func<CancellationToken, Task<ResponseCasesResult<TValue>>> request,
        Action<ResponseCasesResult<TValue>> publish) where TValue : class
    {
        using var operation = new CancellationTokenSource();
        _operation = operation;
        _writing = writing;
        Feedback(activity);
        if (_operation != operation) return;

        ResponseCasesResult<TValue> result;
        try { result = await request(operation.Token); }
        catch (Exception) { result = new(ResponseCasesOutcome.Unavailable); }

        lock (_gate)
        {
            // Sign-out, window disposal and selection changes invalidate completions even if Core answered after cancellation.
            if (_operation != operation) return;
            _operation = null;
            _writing = false;
            _statusText = string.Empty;
            if (result.Outcome is ResponseCasesOutcome.Unauthenticated or ResponseCasesOutcome.UntrustedConnection)
            {
                Reset();
                if (result.Outcome == ResponseCasesOutcome.Unauthenticated)
                {
                    _active = false;
                    SessionExpired?.Invoke(this, EventArgs.Empty);
                }
                else _statusText = T("The local Core connection could not be trusted.");
            }
            else publish(result);
            Notify();
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _active = false;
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
            _active = false;
            Reset();
        }
    }

    private void PublishDetail(ResponseCaseDetail detail)
    {
        ClearHistory();
        _detail = detail;
        _tasks = Array.AsReadOnly(detail.Tasks.Select(task => new ResponseTaskRow(task, TaskStatusLabel(task.Status), DueText(task.DueDate, task.Overdue))).ToArray());
        _links = Array.AsReadOnly(detail.Links.Select(link => new ResponseLinkRow(link, LinkKinds.First(option => option.Code == link.Kind).Label)).ToArray());
    }

    private void AbortOperation()
    {
        var operation = _operation;
        _operation = null;
        _writing = false;
        operation?.Cancel();
    }

    private void Reset()
    {
        AbortOperation();
        ResetSelection();
        _statusText = _query = string.Empty;
        _filterStatus = _filterPriority = null;
        _overdueOnly = false;
        _queue = "all";
        SetPolicy(null);
        _appliedQuery = new(Queue: "all");
        _page = null;
        _cases = [];
    }

    private void ResetSelection()
    {
        _caseId = null;
        _detail = null;
        ClearHistory();
        _tasks = [];
        _links = [];
        PublishVerification(null);
        _needsReload = false;
        _commentText = _linkTarget = string.Empty;
        _linkKind = "endpoint";
        ResetCaseEditor();
        ResetTaskEditor();
    }

    private void ResetCaseEditor()
    {
        _editingCase = false;
        _createId = null;
        _pendingCreate = null;
        _caseTitle = _caseOwner = _tags = _description = _dueTime = string.Empty;
        _priority = "P3";
        _caseDueDate = null;
        _caseStatus = "open";
    }

    private void ResetTaskEditor()
    {
        _editingTask = false;
        _taskId = null;
        _taskTitle = _taskOwner = string.Empty;
        _taskDueDate = null;
        _taskStatus = "todo";
    }

    private void Edit<TValue>(ref TValue field, TValue value, bool enabled, [CallerMemberName] string name = "")
    {
        lock (_gate)
        {
            if (!_active || IsBusy || !enabled || EqualityComparer<TValue>.Default.Equals(field, value)) return;
            field = value;
            Notify(name);
        }
    }

    private void Feedback(string text)
    {
        _statusText = text;
        Notify();
    }

    private void Notify(string name = "") => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));

    private Task InvalidTitle()
    {
        Feedback(T("Enter a title and an optional owner within the character limits."));
        return Task.CompletedTask;
    }

    private static bool ValidTitleAndOwner(string title, string? owner) => SecurityEventContract.IsBoundedText(title, ResponseCaseContract.MaximumTitleLength) &&
        (owner is null || SecurityEventContract.IsBoundedText(owner, ResponseCaseContract.MaximumOwnerLength));
    private static string? OptionalOwner(string value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
    private static DateOnly? Day(DateTime? date) => date is { } value ? DateOnly.FromDateTime(value) : null;
    private string CaseStatusLabel(string status) => CaseStatuses.First(option => option.Code == status).Label;
    private string TaskStatusLabel(string status) => TaskStatuses.First(option => option.Code == status).Label;
    private static string CaseDueLabel(ResponseCaseSummary summary, DateOnly today)
    {
        if (summary.Ticket?.DueTimeUtc is { } time && summary.DueDate is { } day)
        {
            var date = day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) + " " + time;
            return summary.Overdue ? F("Overdue work · due {0} UTC", date) : F("Due {0} UTC", date);
        }
        var caseOverdue = summary.Overdue && summary.DueDate < today;
        var due = DueText(summary.DueDate, caseOverdue);
        if (!summary.Overdue || caseOverdue) return due;
        return due.Length == 0 ? T("Overdue tasks") : F("{0} · overdue tasks", due);
    }
    private static string DueText(DateOnly? day, bool overdue)
    {
        if (day is not { } due) return string.Empty;
        var date = due.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        return overdue ? F("Overdue · {0} UTC", date) : F("Due {0} UTC", date);
    }
    private static string TasksText(ResponseCaseSummary summary) => F("{0} open of {1} tasks", summary.OpenTaskCount, summary.TaskCount);
    private static string Timestamp(DateTimeOffset value) => value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture);
    private static string ReadProblem(ResponseCasesOutcome outcome) => outcome == ResponseCasesOutcome.NotFound
        ? T("This response case was not found.") : T("Response cases are unavailable. Refresh to try again.");
}
