using SentinelAI.Core.Persistence;
using SentinelAI.Core.Auditing;
using SentinelAI.Core.Fleet;
using SentinelAI.Core.Backups;
using SentinelAI.Core.History;
using SentinelAI.Core.Notifications;
using SentinelAI.Core.Operations;

namespace SentinelAI.Core;

internal sealed class AdminInitializationService(
    AdminStore admins,
    OperatorAccountStore operators,
    OperatorAuditStore audit,
    DeviceStore devices,
    EnrollmentStore enrollments,
    FleetStore fleet,
    ControlledActionStore controlledActions,
    InventoryStore inventories,
    SecurityEventStore securityEvents,
    AlertStore alerts,
    DefenderCaseStore defenderCases,
    ResponseCaseStore responseCases,
    TicketIntegrationStore tickets,
    SecurityProfileStore securityProfiles,
    EndpointTelemetryStore telemetry,
    WindowsMaintenanceStore maintenance,
    LicenseStateStore licenses,
    CentralUpdateStore centralUpdates,
    VulnerabilityService vulnerabilities,
    RiskRegisterStore riskRegister,
    RiskHistoryStore riskHistory,
    InstallationLanguageStore language,
    BackupStore backups,
    NotificationStore notifications,
    CoreHostingMode hostingMode) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        await admins.InitializeAsync(allowBootstrap: !hostingMode.IsWindowsService, cancellationToken);
        await operators.InitializeAsync(cancellationToken);
        await audit.InitializeAsync(cancellationToken);
        await devices.InitializeAsync(cancellationToken);
        await enrollments.InitializeAsync(cancellationToken);
        await fleet.InitializeAsync(cancellationToken);
        await controlledActions.InitializeAsync(cancellationToken);
        await inventories.InitializeAsync(cancellationToken);
        await securityEvents.InitializeAsync(cancellationToken);
        await alerts.InitializeAsync(cancellationToken);
        await defenderCases.InitializeAsync(cancellationToken);
        await responseCases.InitializeAsync(cancellationToken);
        await tickets.InitializeAsync(cancellationToken);
        await telemetry.InitializeAsync(cancellationToken);
        await maintenance.InitializeAsync(cancellationToken);
        await securityProfiles.InitializeAsync(cancellationToken);
        await inventories.BackfillAlertsAsync(cancellationToken);
        await notifications.InitializeAsync(cancellationToken);
        await licenses.InitializeAsync(cancellationToken);
        await centralUpdates.InitializeAsync(cancellationToken);
        await vulnerabilities.InitializeAsync(cancellationToken);
        await riskRegister.InitializeAsync(cancellationToken);
        await riskHistory.InitializeAsync(cancellationToken);
        await language.InitializeAsync(cancellationToken);
        await backups.InitializeAsync(cancellationToken);
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
