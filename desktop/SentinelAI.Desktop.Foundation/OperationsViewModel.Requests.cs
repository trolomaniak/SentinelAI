using SentinelAI.Contracts.Fleet;
using SentinelAI.Contracts.Operations;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Foundation;

public sealed partial class OperationsViewModel
{
    private async Task ReadDevicesAsync(string search, int offset, CancellationTokenSource operation)
    {
        var result = await fleet.GetFleetAsync(new FleetReadQuery(search, null, false, null, null, offset, PageSize), operation.Token);
        lock (_gate)
        {
            if (!IsCurrent(operation)) return;
            if (result.Outcome is DeviceReadOutcome.Unauthenticated or DeviceReadOutcome.UntrustedConnection)
            {
                EndSession();
                return;
            }
            if (result is not { Outcome: DeviceReadOutcome.Success, Value: { } page } ||
                page.Offset != offset || page.Limit != PageSize)
            {
                _devicePage = new(search, 0, 0);
                Devices = [];
                _selectedDevice = null;
                ErrorText = T("Fleet information could not be loaded.");
                return;
            }
            _devicePage = new(search, page.Offset, page.Total);
            Devices = Array.AsReadOnly(page.Devices.Select(device => new OperationsTargetChoice(device.EndpointId,
                F("{0} · {1}", device.Name, device.EndpointId.ToString("D")))).ToArray());
            _selectedDevice = Devices.FirstOrDefault(choice => choice == _selectedDevice);
        }
    }

    private async Task ReadCasesAsync(string search, int offset, CancellationTokenSource operation)
    {
        var result = await cases.GetResponseCasesAsync(new ResponseCasesQuery(search, Offset: offset, Limit: PageSize), operation.Token);
        lock (_gate)
        {
            if (!IsCurrent(operation)) return;
            if (result.Outcome is ResponseCasesOutcome.Unauthenticated or ResponseCasesOutcome.UntrustedConnection)
            {
                EndSession();
                return;
            }
            if (result is not { Outcome: ResponseCasesOutcome.Success, Value: { } page } ||
                page.Offset != offset || page.Limit != PageSize)
            {
                _casePage = new(search, 0, 0);
                Cases = [];
                _selectedCase = null;
                ErrorText = T("Cases could not be loaded.");
                return;
            }
            _casePage = new(search, page.Offset, page.Total);
            Cases = Array.AsReadOnly(page.Items.Select(responseCase => new OperationsTargetChoice(responseCase.CaseId,
                F("{0} · {1}", responseCase.Title, responseCase.CaseId.ToString("D")), responseCase.Version,
                responseCase.Status, responseCase.DueDate)).ToArray());
            _selectedCase = Cases.FirstOrDefault(choice => choice == _selectedCase);
        }
    }

    private async Task ReadActionsAsync(int offset, CancellationTokenSource operation)
    {
        var result = await client.GetActionsAsync(offset, PageSize, operation.Token);
        lock (_gate)
        {
            if (!HandleSession(result.Outcome, operation)) return;
            if (result is { Outcome: ComputerEnrollmentOutcome.Success, Value: { } page } &&
                page.Offset == offset && page.Limit == PageSize && OperationsContract.IsValid(page))
            {
                _actions = page;
                ActionHistory = Array.AsReadOnly(page.Items.Select(OperationsPresentation.Action).ToArray());
                if (_actionRetry is { } retry && page.Items.Any(item => item.ActionId == retry.Id && item.Status != "started"))
                    _actionRetry = null;
                return;
            }
            _actions = null;
            ActionHistory = [];
            ErrorText = ReadFailure(result.Outcome, T("Check history could not be loaded."));
        }
    }

    private async Task ReadDeliveriesAsync(int offset, CancellationTokenSource operation)
    {
        var result = await client.GetDeliveriesAsync(offset, PageSize, operation.Token);
        lock (_gate)
        {
            if (!HandleSession(result.Outcome, operation)) return;
            if (result is { Outcome: ComputerEnrollmentOutcome.Success, Value: { } page } &&
                page.Offset == offset && page.Limit == PageSize && OperationsContract.IsValid(page))
            {
                _deliveries = page;
                DeliveryHistory = Array.AsReadOnly(page.Items.Select(OperationsPresentation.Delivery).ToArray());
                if (_ticketRetry is { } retry && page.Items.FirstOrDefault(item => item.DeliveryId == retry.Id) is
                    { Status: not "sending" } completed)
                {
                    _lastDelivery = completed;
                    _ticketRetry = null;
                }
                return;
            }
            _deliveries = null;
            DeliveryHistory = [];
            ErrorText = ReadFailure(result.Outcome, T("Ticket delivery history could not be loaded."));
        }
    }

    private async Task ReadTicketSettingsAsync(CancellationTokenSource operation)
    {
        var result = await client.GetTicketSettingsAsync(operation.Token);
        lock (_gate)
        {
            if (!HandleSession(result.Outcome, operation)) return;
            if (result.Outcome == ComputerEnrollmentOutcome.Success && OperationsContract.IsValid(result.Value))
            {
                SetTicketSettings(result.Value);
                return;
            }
            SetTicketSettings(null);
            ErrorText = ReadFailure(result.Outcome, T("Ticket settings could not be loaded."));
        }
    }

    private async Task RunActionAsync(Guid id, ControlledActionRequest request, CancellationTokenSource operation)
    {
        var result = await client.RunActionAsync(id, request, operation.Token);
        lock (_gate)
        {
            if (!HandleSession(result.Outcome, operation)) return;
            if (result is not { Outcome: ComputerEnrollmentOutcome.Success, Value: { } receipt } ||
                !OperationsContract.IsValid(receipt) || receipt.ActionId != id || receipt.EndpointId != request.EndpointId ||
                receipt.Kind != request.Kind)
            {
                if (DefinitivelyRejected(result.Outcome)) _actionRetry = null;
                ErrorText = WriteFailure(result.Outcome, T("The check response is unavailable. Refresh its history before requesting it again."));
                return;
            }
            if (receipt.Status != "started") _actionRetry = null;
            StatusText = OperationsPresentation.ActionStatus(receipt);
        }
        await ReadActionsAsync(0, operation);
    }

    private async Task SendTicketAsync(Guid id, TicketDeliveryRequest request, CancellationTokenSource operation)
    {
        var result = await client.SendTicketAsync(id, request, operation.Token);
        lock (_gate)
        {
            if (!HandleSession(result.Outcome, operation)) return;
            if (result is not { Outcome: ComputerEnrollmentOutcome.Success, Value: { } receipt } ||
                !OperationsContract.IsValid(receipt) || receipt.DeliveryId != id || receipt.CaseId != request.CaseId ||
                receipt.CaseVersion != request.ExpectedCaseVersion || receipt.PolicyVersion != request.ExpectedPolicyVersion)
            {
                if (DefinitivelyRejected(result.Outcome)) _ticketRetry = null;
                if (result.Outcome is ComputerEnrollmentOutcome.Conflict or ComputerEnrollmentOutcome.NotFound)
                    _selectedCase = null;
                ErrorText = WriteFailure(result.Outcome, T("The delivery response is unavailable. Refresh delivery history before trying again."));
                return;
            }
            _lastDelivery = receipt;
            if (receipt.Status != "sending") _ticketRetry = null;
            StatusText = OperationsPresentation.DeliveryStatus(receipt);
        }
        await ReadDeliveriesAsync(0, operation);
    }

    private async Task CompleteTicketSettingsAsync(Task<ComputerEnrollmentResult<TicketIntegrationSettings>> request,
        CancellationTokenSource operation)
    {
        var result = await request;
        lock (_gate)
        {
            if (!HandleSession(result.Outcome, operation)) return;
            if (result.Outcome == ComputerEnrollmentOutcome.Success && OperationsContract.IsValid(result.Value))
            {
                SetTicketSettings(result.Value);
                StatusText = T("Ticket settings saved.");
                return;
            }
            if (result.Outcome != ComputerEnrollmentOutcome.Rejected) SetTicketSettings(null);
            ErrorText = WriteFailure(result.Outcome, T("Ticket settings could not be saved."));
        }
    }

    private void SetTicketSettings(TicketIntegrationSettings? value)
    {
        _ticketSettings = value;
        _ticketEnabled = value?.Enabled == true;
        _clearTicketDestination = _clearTicketSecret = false;
    }

    private bool HandleSession(ComputerEnrollmentOutcome outcome, CancellationTokenSource operation)
    {
        if (!IsCurrent(operation)) return false;
        if (outcome is not (ComputerEnrollmentOutcome.Unauthenticated or ComputerEnrollmentOutcome.UntrustedConnection)) return true;
        EndSession();
        return false;
    }

    private static bool DefinitivelyRejected(ComputerEnrollmentOutcome outcome) => outcome is
        ComputerEnrollmentOutcome.Conflict or ComputerEnrollmentOutcome.NotFound or ComputerEnrollmentOutcome.Rejected or ComputerEnrollmentOutcome.Forbidden;

    private static string ReadFailure(ComputerEnrollmentOutcome outcome, string fallback) => outcome switch
    {
        ComputerEnrollmentOutcome.NotFound => T("Actions and tickets require a compatible Core version."),
        ComputerEnrollmentOutcome.Forbidden => T("An administrator session is required."),
        _ => fallback
    };

    private static string WriteFailure(ComputerEnrollmentOutcome outcome, string uncertain) => outcome switch
    {
        ComputerEnrollmentOutcome.Conflict => T("This request conflicts with current state. Refresh before continuing."),
        ComputerEnrollmentOutcome.NotFound => T("The selected computer or case is no longer available."),
        ComputerEnrollmentOutcome.Rejected => T("Core rejected the operation. Review its settings and try again."),
        ComputerEnrollmentOutcome.Forbidden => T("An administrator session is required."),
        _ => uncertain
    };
}
