using System.ComponentModel;
using SentinelAI.Contracts.WindowsControls;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Foundation;

public sealed partial class DevicesViewModel
{
    private CancellationTokenSource? _windowsControlsCancellation;
    private WindowsControlPresentation? _windowsControls;
    private string _windowsControlsStatusText = string.Empty;

    public bool HasWindowsControlsClient => _client is IWindowsControlsClient;
    public WindowsControlPresentation? WindowsControls { get { lock (_gate) return _windowsControls; } }
    public string WindowsControlsStatusText { get { lock (_gate) return _windowsControlsStatusText; } }
    public bool CanRefreshWindowsControls
    {
        get { lock (_gate) return !_disposed && HasWindowsControlsClient && _detail is not null && _windowsControlsCancellation is null; }
    }

    public bool CanPreviousWindowsControlsPage
    {
        get { lock (_gate) return CanRefreshWindowsControls && _windowsControls is { Offset: > 0 }; }
    }

    public bool CanNextWindowsControlsPage
    {
        get
        {
            lock (_gate)
                return CanRefreshWindowsControls && _windowsControls is { } page &&
                       page.Offset + page.Limit < page.Total && page.Offset + page.Limit <= WindowsControlContract.MaximumOffset;
        }
    }

    public Task RefreshWindowsControlsAsync()
    {
        lock (_gate)
            return CanRefreshWindowsControls && _client is IWindowsControlsClient client && _detail is { } detail
                ? StartWindowsControlsLocked(client, detail.EndpointId, _windowsControls?.Offset ?? 0)
                : Task.CompletedTask;
    }

    public Task PreviousWindowsControlsPageAsync()
    {
        lock (_gate)
            return CanPreviousWindowsControlsPage && _client is IWindowsControlsClient client && _windowsControls is { } page
                ? StartWindowsControlsLocked(client, page.EndpointId, Math.Max(0, page.Offset - page.Limit))
                : Task.CompletedTask;
    }

    public Task NextWindowsControlsPageAsync()
    {
        lock (_gate)
            return CanNextWindowsControlsPage && _client is IWindowsControlsClient client && _windowsControls is { } page
                ? StartWindowsControlsLocked(client, page.EndpointId, page.Offset + page.Limit)
                : Task.CompletedTask;
    }

    private Task StartWindowsControlsLocked(IWindowsControlsClient client, Guid endpointId, int offset)
    {
        var cancellation = new CancellationTokenSource();
        _windowsControlsCancellation = cancellation;
        _windowsControls = null;
        _windowsControlsStatusText = T("Loading Windows controls…");
        NotifyWindowsControls();
        return LoadWindowsControlsAsync(client, cancellation, endpointId, offset);
    }

    private async Task LoadWindowsControlsAsync(IWindowsControlsClient client, CancellationTokenSource cancellation,
        Guid endpointId, int offset)
    {
        DeviceReadResult<WindowsControlView> result;
        try { result = await client.GetWindowsControlsAsync(endpointId, offset, WindowsControlContract.DefaultPageSize, cancellation.Token); }
        catch (Exception) { result = new(DeviceReadOutcome.Unavailable); }
        lock (_gate)
        {
            var current = ReferenceEquals(cancellation, _windowsControlsCancellation);
            cancellation.Dispose();
            if (!current || _disposed || _detail?.EndpointId != endpointId) return;
            _windowsControlsCancellation = null;
            if (result.Outcome is DeviceReadOutcome.Unauthenticated or DeviceReadOutcome.UntrustedConnection)
            {
                ClearLocked();
                NotifyAll();
                SessionExpired?.Invoke(this, EventArgs.Empty);
                return;
            }

            if (result is { Outcome: DeviceReadOutcome.Success, Value: { } view } && view.EndpointId == endpointId &&
                view.Offset == offset && view.Limit == WindowsControlContract.DefaultPageSize && WindowsControlContract.IsValid(view))
            {
                _windowsControls = new WindowsControlPresentation(view);
                _windowsControlsStatusText = _windowsControls.FreshnessText;
            }
            else
                _windowsControlsStatusText = result.Outcome switch
                {
                    DeviceReadOutcome.NotFound => T("Windows controls are unavailable for this endpoint or Core version."),
                    DeviceReadOutcome.InvalidResponse or DeviceReadOutcome.Success => T("Core returned an invalid Windows controls response."),
                    DeviceReadOutcome.TooLarge => T("The Windows controls response exceeds the supported size."),
                    _ => T("Windows controls are unavailable. Refresh to try again.")
                };
            NotifyWindowsControls();
        }
    }

    private void ClearWindowsControlsLocked()
    {
        var cancellation = _windowsControlsCancellation;
        _windowsControlsCancellation = null;
        _windowsControls = null;
        _windowsControlsStatusText = string.Empty;
        cancellation?.Cancel();
    }

    private void NotifyWindowsControls()
    {
        foreach (var property in new[]
        {
            nameof(WindowsControls), nameof(WindowsControlsStatusText), nameof(CanRefreshWindowsControls),
            nameof(CanPreviousWindowsControlsPage), nameof(CanNextWindowsControlsPage)
        }) PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(property));
    }
}
