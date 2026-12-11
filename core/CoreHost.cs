using System.Net;
using System.Net.Http.Headers;
using System.Globalization;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.BearerToken;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Hosting.WindowsServices;
using SentinelAI.Contracts.DefenderDetections;
using SentinelAI.Contracts.Enrollment;
using SentinelAI.Contracts.Heartbeat;
using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.Inventory;
using SentinelAI.Contracts.SecurityEvents;
using SentinelAI.Contracts.WindowsMaintenance;
using SentinelAI.Contracts.OperatorAccess;
using SentinelAI.Core.Auditing;
using SentinelAI.Core.Fleet;
using SentinelAI.Core.Persistence;
using SentinelAI.Core.Backups;
using SentinelAI.Core.History;
using SentinelAI.Core.Notifications;
using SentinelAI.Core.Operations;
using SentinelAI.Core.OperatorAccess;
using SentinelAI.Localization;
using SentinelAI.Core.Reports;
using SentinelAI.Licensing;
using SentinelAI.Rules;
using SentinelAI.Hosting;

namespace SentinelAI.Core;

public static class CoreHost
{
    private const string PilotReportRoute = "/api/admin/reports/pilot";

    public static WebApplication Build(string[] args, Action<WebApplicationBuilder>? configureBuilder = null)
        => Build(args, WindowsServiceHelpers.IsWindowsService(), configureBuilder);

    // The service-policy branch is testable on any host; SCM lifetime activation remains
    // exclusively controlled by the official Windows service detector.
    internal static WebApplication Build(string[] args, bool isWindowsService,
        Action<WebApplicationBuilder>? configureBuilder = null,
        Action<WebApplication>? configureBeforeAuthentication = null)
    {
        var pilot = PilotHostConfiguration.Read(args, agent: false);
        CoreServiceHosting.ValidateStartup(isWindowsService, pilot.Values is not null,
            Environment.GetEnvironmentVariable("SENTINELAI_BOOTSTRAP_USERNAME"),
            Environment.GetEnvironmentVariable("SENTINELAI_BOOTSTRAP_PASSWORD"));
        var builder = pilot.Values is null && !isWindowsService ? WebApplication.CreateBuilder(args) :
            WebApplication.CreateBuilder(new WebApplicationOptions
            {
                Args = pilot.Arguments,
                ContentRootPath = AppContext.BaseDirectory
            });
        if (pilot.Values is not null)
        {
            builder.Configuration.Sources.Clear();
            builder.Configuration.AddInMemoryCollection(pilot.Values);
            builder.WebHost.UseUrls(pilot.Values["urls"]!);
        }

        // The central role adds one HTTPS listener for Agents on the local network next to the
        // loopback HTTP listener. Otherwise an explicit URL or Kestrel configuration can enable
        // HTTPS or another interface, and without one the API is reachable only from this machine.
        var localNetwork = LocalNetworkOptions.Load(builder.Configuration);
        builder.Services.AddSingleton(new LocalNetworkState(localNetwork));
        builder.Services.AddSingleton<ILocalNetworkCertificateSource, MachineStoreCertificateSource>();
        if (localNetwork is not null)
        {
            LocalNetworkHosting.Configure(builder, localNetwork);
        }
        else if (string.IsNullOrWhiteSpace(builder.Configuration["urls"]))
        {
            builder.WebHost.UseUrls("http://127.0.0.1:5000");
        }

        builder.Services.AddWindowsService(options => options.ServiceName = CoreServiceHosting.ServiceName);
        // Preserve the existing sanitized logger setup instead of the service package's
        // optional Event Log provider (which would require an installer-created source).
        builder.Logging.ClearProviders();
        builder.Logging.AddJsonConsole();
        builder.Services.AddSingleton(new CoreHostingMode(isWindowsService));
        if (isWindowsService)
            builder.Services.Configure<HostOptions>(options =>
            {
                options.ShutdownTimeout = CoreServiceHosting.ShutdownTimeout;
                options.BackgroundServiceExceptionBehavior = BackgroundServiceExceptionBehavior.StopHost;
            });

        builder.Services.Configure<PasswordHasherOptions>(options =>
        {
            options.IterationCount = AdminStore.PasswordHashIterations;
        });
        builder.Services.AddSingleton<IPasswordHasher<AdminRecord>, PasswordHasher<AdminRecord>>();
        builder.Services.AddSingleton<AdminStore>();
        builder.Services.AddSingleton<OperatorAuditStore>();
        builder.Services.AddSingleton<SupportDiagnosticService>();
        builder.Services.AddSingleton<FleetStore>();
        builder.Services.AddSingleton<FleetReadStore>();
        builder.Services.AddSingleton<FleetAgentRelease>();
        builder.Services.AddSingleton<ControlledActionStore>();
        builder.Services.AddSingleton<TicketIntegrationStore>();
        builder.Services.AddSingleton<IBackupKeyProtection, WindowsBackupKeyProtection>();
        builder.Services.AddSingleton<BackupStore>();
        builder.Services.AddSingleton<IBackupSnapshotSource, SqliteBackupSnapshotSource>();
        builder.Services.AddSingleton<BackupService>();
        builder.Services.AddSingleton<DeviceStore>();
        builder.Services.AddSingleton<DeviceReadStore>();
        builder.Services.AddSingleton<EnrollmentStore>();
        builder.Services.AddSingleton<InventoryStore>();
        builder.Services.AddSingleton(SecurityEventRetention.Default);
        builder.Services.AddSingleton(EventRuleEngine.CreateDefault());
        builder.Services.AddSingleton<SecurityEventStore>();
        builder.Services.AddSingleton<DefenderDetectionReadStore>();
        builder.Services.AddSingleton<DefenderResponseReadStore>();
        builder.Services.AddSingleton<DefenderCaseStore>();
        builder.Services.AddSingleton<ResponseCaseStore>();
        builder.Services.AddSingleton<SecurityProfileStore>();
        builder.Services.AddSingleton<MonitoringCoverageReadStore>();
        builder.Services.AddSingleton<OperationsOverviewReadStore>();
        builder.Services.AddSingleton<SoftwareCatalogReadStore>();
        builder.Services.AddSingleton<AlertStore>();
        builder.Services.AddSingleton<INotificationCredentialProtection, WindowsNotificationCredentialProtection>();
        builder.Services.AddSingleton<NotificationStore>();
        builder.Services.AddSingleton<INotificationSender, NotificationSender>();
        builder.Services.AddSingleton<ITicketWebhookSender, NotificationSender>();
        builder.Services.AddSingleton(TelemetryRuleEngine.CreateDefault());
        builder.Services.AddSingleton<EndpointTelemetryStore>();
        builder.Services.AddSingleton<WindowsControlsReadStore>();
        builder.Services.AddSingleton<WindowsMaintenanceStore>();
        builder.Services.AddSingleton(RuleEngine.CreateDefault());
        var riskOptions = RiskScoringOptions.Load(builder.Configuration);
        builder.Services.AddSingleton(riskOptions);
        builder.Services.AddSingleton<TimeProvider>(TimeProvider.System);
        builder.Services.AddSingleton<RiskReadStore>();
        builder.Services.AddSingleton<RiskHistoryStore>();
        builder.Services.AddSingleton<SecurityReportReadStore>();
        builder.Services.AddSingleton<PilotReportReadStore>();
        var licenseOptions = LicenseVerificationOptions.Load(builder.Configuration);
        builder.Services.AddSingleton(licenseOptions);
        builder.Services.AddSingleton(licenseOptions.Renewal);
        builder.Services.AddSingleton<LicenseVerificationService>();
        builder.Services.AddSingleton<LicenseStateStore>();
        builder.Services.AddSingleton(PilotLicenseOptions.Load(builder.Configuration));
        builder.Services.AddSingleton(AgentUpdatePackage.Load(builder.Configuration));
        // MVP-7: the optional central update from the owner's server, off until an administrator enables it.
        builder.Services.AddSingleton(CentralUpdateOptions.Load(builder.Configuration));
        builder.Services.AddSingleton<CentralUpdateStore>();
        // TASK-030: signed vulnerability feeds, verified with the update trust built into Core.
        builder.Services.AddSingleton(VulnerabilityOptions.Load(builder.Configuration));
        builder.Services.AddSingleton<VulnerabilityFeedCache>();
        builder.Services.AddSingleton<VulnerabilityFeedStore>();
        builder.Services.AddSingleton<VulnerabilityService>();
        builder.Services.AddSingleton<VulnerabilityCenterReadStore>();
        builder.Services.AddSingleton<VulnerabilityCenterService>();
        // TASK-032: the operational Risk Register, kept apart from technical scoring.
        builder.Services.AddSingleton<RiskRegisterStore>();
        // The installation language (English or Polish), chosen in Setup and changeable in Desktop.
        builder.Services.AddSingleton(InstallationLanguageOptions.Load(builder.Configuration));
        builder.Services.AddSingleton<InstallationLanguageStore>();
        builder.Services.AddSingleton(services => new CentralUpdateService(
            services.GetRequiredService<CentralUpdateOptions>(),
            Path.Combine(Path.GetDirectoryName(services.GetRequiredService<AdminStore>().DatabasePath)!, "central-update"),
            services.GetRequiredService<CentralUpdateStore>(),
            new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false }) { Timeout = Timeout.InfiniteTimeSpan },
            services.GetRequiredService<TimeProvider>(),
            services.GetRequiredService<ILogger<CentralUpdateService>>(),
            services.GetRequiredService<VulnerabilityService>()));
        builder.Services.AddSingleton<LicenseClock>();
        builder.Services.AddSingleton<ILicenseLeaseClient, LicenseLeaseClient>();
        builder.Services.AddSingleton<LicenseStateService>();
        builder.Services.AddSingleton(AiOptions.Load(builder.Configuration));
        builder.Services.AddSingleton<IAiGatewayClient>(services =>
            new AiGatewayClient(services.GetRequiredService<AiOptions>()));
        builder.Services.AddSingleton<AiExplanationService>();
        builder.Services.AddHostedService<AdminInitializationService>();
        builder.Services.AddHostedService<OperatorAuditRetentionWorker>();
        builder.Services.AddHostedService<SoftwareInventoryBackfillWorker>();
        builder.Services.AddHostedService<RiskHistoryWorker>();
        builder.Services.AddHostedService<NotificationWorker>();
        builder.Services.AddHostedService(services => services.GetRequiredService<BackupService>());
        builder.Services.AddHostedService<LicenseRenewalWorker>();
        builder.Services.AddHostedService(services => services.GetRequiredService<CentralUpdateService>());

        builder.Services.AddDataProtection()
            .UseEphemeralDataProtectionProvider()
            .AddKeyManagementOptions(options => options.XmlRepository = new InMemoryKeyRepository());
        builder.Services.AddAuthentication(BearerTokenDefaults.AuthenticationScheme)
            .AddBearerToken(options =>
            {
                options.BearerTokenExpiration = TimeSpan.FromMinutes(15);
                options.RefreshTokenExpiration = TimeSpan.FromMinutes(15);
            });
        builder.Services.AddSingleton<OperatorAccountStore>();
        builder.Services.AddSingleton<OperatorPasswordVerifier>();
        builder.Services.AddSingleton<OperatorSessionRegistry>();
        builder.Services.AddSingleton<OperatorChallengeRegistry>();
        builder.Services.AddSingleton<IOperatorMfaSecretProtection, WindowsOperatorMfaSecretProtection>();
        builder.Services.AddAuthorization(options =>
        {
            options.DefaultPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser()
                .RequireRole(OperatorAccessContract.Administrator).Build();
            options.AddPolicy(OperatorAccessEndpoints.ReadPolicy, policy => policy.RequireAuthenticatedUser()
                .RequireRole(OperatorAccessContract.Administrator, OperatorAccessContract.Technician, OperatorAccessContract.Reader));
            options.AddPolicy(OperatorAccessEndpoints.WorkPolicy, policy => policy.RequireAuthenticatedUser()
                .RequireRole(OperatorAccessContract.Administrator, OperatorAccessContract.Technician));
        });
        builder.Services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            options.AddFixedWindowLimiter("login", policy =>
            {
                policy.PermitLimit = 5;
                policy.Window = TimeSpan.FromMinutes(1);
                policy.QueueLimit = 0;
            });
            options.AddFixedWindowLimiter("operator-mfa", policy =>
            {
                policy.PermitLimit = 15;
                policy.Window = TimeSpan.FromMinutes(1);
                policy.QueueLimit = 0;
            });
            options.AddFixedWindowLimiter("ai-explanation", policy =>
            {
                policy.PermitLimit = 5;
                policy.Window = TimeSpan.FromMinutes(1);
                policy.QueueLimit = 0;
            });
            options.AddPolicy("license-verification", context => RateLimitPartition.GetFixedWindowLimiter(
                context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                _ => new FixedWindowRateLimiterOptions
                {
                    PermitLimit = 30,
                    Window = TimeSpan.FromMinutes(1),
                    QueueLimit = 0,
                    AutoReplenishment = true
                }));
            options.AddPolicy("heartbeat", context => RateLimitPartition.GetFixedWindowLimiter(
                context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                _ => new FixedWindowRateLimiterOptions
                {
                    PermitLimit = 30,
                    Window = TimeSpan.FromMinutes(1),
                    QueueLimit = 0,
                    AutoReplenishment = true
                }));
            options.AddPolicy("enrollment", context => RateLimitPartition.GetFixedWindowLimiter(
                context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                _ => new FixedWindowRateLimiterOptions
                {
                    PermitLimit = 20,
                    Window = TimeSpan.FromMinutes(1),
                    QueueLimit = 0,
                    AutoReplenishment = true
                }));
            options.AddPolicy("inventory", context => RateLimitPartition.GetFixedWindowLimiter(
                context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                _ => new FixedWindowRateLimiterOptions
                {
                    PermitLimit = 30,
                    Window = TimeSpan.FromMinutes(1),
                    QueueLimit = 0,
                    AutoReplenishment = true
                }));
            // Agents send telemetry hourly and retry after five minutes; this matches the inventory allowance.
            options.AddPolicy("security-telemetry", context => RateLimitPartition.GetFixedWindowLimiter(
                context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                _ => new FixedWindowRateLimiterOptions
                {
                    PermitLimit = 30,
                    Window = TimeSpan.FromMinutes(1),
                    QueueLimit = 0,
                    AutoReplenishment = true
                }));
            options.AddPolicy("windows-maintenance", context => RateLimitPartition.GetFixedWindowLimiter(
                context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                _ => new FixedWindowRateLimiterOptions
                {
                    PermitLimit = 30,
                    Window = TimeSpan.FromMinutes(1),
                    QueueLimit = 0,
                    AutoReplenishment = true
                }));
            // Agents check for an update hourly and fetch the package at most once per release.
            options.AddPolicy("agent-update", context => RateLimitPartition.GetFixedWindowLimiter(
                context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                _ => new FixedWindowRateLimiterOptions
                {
                    PermitLimit = 10,
                    Window = TimeSpan.FromMinutes(1),
                    QueueLimit = 0,
                    AutoReplenishment = true
                }));
            // Agents space event batches at least 2 s apart (<= 30/min); this leaves 2x headroom.
            options.AddPolicy("security-events", context => RateLimitPartition.GetFixedWindowLimiter(
                context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                _ => new FixedWindowRateLimiterOptions
                {
                    PermitLimit = 60,
                    Window = TimeSpan.FromMinutes(1),
                    QueueLimit = 0,
                    AutoReplenishment = true
                }));
        });

        configureBuilder?.Invoke(builder);
        var app = builder.Build();
        _ = app.Services.GetRequiredService<OperatorPasswordVerifier>();

        // The local-network listener serves the Agent routes only. This runs first, so health,
        // authentication and administrator routes never answer there.
        app.Use(async (context, next) =>
        {
            if (LocalNetworkRoutes.IsLocalNetworkRequest(context) &&
                !LocalNetworkRoutes.IsAllowed(context.Request.Method, context.Request.Path.Value))
            {
                context.Response.Headers.CacheControl = "no-store";
                context.Response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }

            await next(context);
        });

        app.UseRouting();
        configureBeforeAuthentication?.Invoke(app);
        app.Use(async (context, next) =>
        {
            if (context.Request.Path.StartsWithSegments("/api/admin/notifications") ||
                context.Request.Path.StartsWithSegments(MonitoringCoverageEndpoints.Route) ||
                context.Request.Path.StartsWithSegments(OperationsOverviewEndpoints.Route) ||
                context.Request.Path.StartsWithSegments(RiskHistoryEndpoints.Route) ||
                context.Request.Path.StartsWithSegments(SoftwareCatalogEndpoints.Route) ||
                context.Request.Path.StartsWithSegments(VulnerabilityCenterEndpoints.Route) ||
                context.Request.Path.StartsWithSegments(DefenderResponseEndpoints.Route) ||
                context.Request.Path.StartsWithSegments(ResponseCaseEndpoints.Route) ||
                context.Request.Path.StartsWithSegments(SecurityProfileEndpoints.Route) ||
                context.Request.Path.StartsWithSegments(OperatorAuditEndpoints.Route) ||
                context.Request.Path.StartsWithSegments(SupportDiagnosticEndpoints.Route) ||
                context.Request.Path.StartsWithSegments(FleetEndpoints.Route) ||
                context.Request.Path.StartsWithSegments(ControlledActionsEndpoints.Route) ||
                context.Request.Path.StartsWithSegments(TicketIntegrationEndpoints.Route) ||
                context.Request.Path.StartsWithSegments(PilotReportRoute) ||
                context.Request.Path.StartsWithSegments(WindowsControlsEndpoints.Route) ||
                context.Request.Path.StartsWithSegments(WindowsMaintenanceEndpoints.Route))
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!NotificationEndpoints.IsLocal(context))
                {
                    context.Response.StatusCode = StatusCodes.Status403Forbidden;
                    return;
                }
            }
            // Apply the credential transport guard before binding or reading any authentication body.
            if (context.Request.Path.StartsWithSegments("/api/auth") ||
                context.Request.Path.StartsWithSegments("/api/admin/me") ||
                context.Request.Path.StartsWithSegments(OperatorAccessEndpoints.AccountRoute))
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context))
                {
                    context.Response.StatusCode = StatusCodes.Status403Forbidden;
                    return;
                }
            }
            if (context.Request.Path.StartsWithSegments("/api/admin/license") ||
                context.Request.Path.StartsWithSegments("/api/admin/reports") ||
                context.Request.Path == "/api/admin/incidents/export" ||
                (context.Request.Path.StartsWithSegments("/api/admin/alerts") &&
                 context.Request.Path.Value?.TrimEnd('/').EndsWith("/explanation", StringComparison.OrdinalIgnoreCase) == true))
                context.Response.Headers.CacheControl = "no-store";
            await next(context);
        });
        app.UseRateLimiter();
        app.UseAuthentication();
        app.Use(OperatorAccessEndpoints.ValidateSessionAsync);
        app.Use(OperatorAuditEndpoints.RecordAsync);
        app.UseAuthorization();

        app.MapOperatorAccess();
        app.MapOperatorAudit();
        app.MapSupportDiagnostics();
        app.MapFleet();
        app.MapControlledActions();
        app.MapTicketIntegration();
        app.MapBackupEndpoints(IsLocalOrHttps);
        app.MapNotificationEndpoints();
        app.MapMonitoringCoverageEndpoints();
        app.MapOperationsOverviewEndpoints();
        app.MapRiskHistoryEndpoints();
        app.MapSoftwareCatalogEndpoints();
        app.MapVulnerabilityCenterEndpoints();
        app.MapDefenderResponseEndpoints();
        app.MapResponseCaseEndpoints();
        app.MapSecurityProfileEndpoints();
        app.MapWindowsMaintenanceEndpoints();
        app.MapWindowsControlsEndpoints();

        app.MapGet("/api/health", () => Results.Ok(new { status = "healthy" }))
            .AllowAnonymous();

        // The installation language is public: Desktop shows its sign-in in it before anyone signs in.
        app.MapGet("/api/language", (HttpContext context, InstallationLanguageStore language) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                return Results.Ok(new InstallationLanguageView(UiLanguages.Code(language.Current)));
            })
            .AllowAnonymous();

        app.MapPut("/api/admin/settings/language", async (InstallationLanguageRequest? request, HttpContext context, InstallationLanguageStore language,
                CancellationToken cancellationToken) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context)) return Results.StatusCode(StatusCodes.Status403Forbidden);
                if (!UiLanguages.TryParse(request?.Language, out var chosen)) return Results.BadRequest();
                await language.SetAsync(chosen, cancellationToken);
                return Results.Ok(new InstallationLanguageView(UiLanguages.Code(language.Current)));
            })
            .RequireAuthorization()
            .WithAudit("settings.language")
            .WithMetadata(new RequestSizeLimitAttribute(1024));

        app.MapPost("/api/agent/heartbeat", async (
                HeartbeatRequest? request,
                HttpContext context,
                DeviceStore devices,
                EnrollmentStore enrollments,
                CancellationToken cancellationToken) =>
            {
                if (request is null || request.InstallationId == Guid.Empty)
                {
                    return Results.BadRequest();
                }

                DeviceRecord? device;
                var authorization = context.Request.Headers.Authorization.ToString();
                if (!string.IsNullOrEmpty(authorization))
                {
                    if (!IsLocalOrHttps(context))
                    {
                        return Results.StatusCode(StatusCodes.Status403Forbidden);
                    }

                    if (!TryReadAgentCredential(authorization, out var endpointId, out var credential) ||
                        !await enrollments.AuthenticateAsync(
                            request.InstallationId, endpointId, credential, cancellationToken))
                    {
                        return Results.Unauthorized();
                    }

                    device = await devices.RecordEnrolledHeartbeatAsync(request.InstallationId, cancellationToken);
                }
                else
                {
                    if (!IsLoopback(context.Connection.RemoteIpAddress))
                    {
                        return Results.StatusCode(StatusCodes.Status403Forbidden);
                    }

                    device = await devices.RecordHeartbeatAsync(request.InstallationId, cancellationToken);
                    if (device is null)
                    {
                        return Results.Unauthorized();
                    }
                }

                return Results.Ok(new HeartbeatResponse(
                    device.InstallationId,
                    device.LastSeenUtc,
                    device.HealthStatus));
            })
            .AllowAnonymous()
            .RequireRateLimiting("heartbeat")
            .WithMetadata(new RequestSizeLimitAttribute(16 * 1024));

        app.MapPost("/api/agent/enroll", async (
                EnrollmentRequest? request,
                HttpContext context,
                EnrollmentStore enrollments,
                CancellationToken cancellationToken) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context))
                {
                    return Results.StatusCode(StatusCodes.Status403Forbidden);
                }

                if (request is null || request.InstallationId == Guid.Empty)
                {
                    return Results.BadRequest();
                }

                var attempt = await enrollments.TryEnrollAsync(request, cancellationToken, LocalNetworkRoutes.IsLocalNetworkRequest(context));
                return attempt.Outcome switch
                {
                    EnrollmentOutcome.Enrolled => Results.Ok(attempt.Response),
                    EnrollmentOutcome.AlreadyEnrolled => Results.Conflict(),
                    _ => Results.Unauthorized()
                };
            })
            .AllowAnonymous()
            .RequireRateLimiting("enrollment")
            .WithMetadata(new RequestSizeLimitAttribute(16 * 1024));

        // MVP-2: the Agent Setup asks whether its code can still enroll before it changes anything. Never consumes it.
        app.MapPost("/api/agent/enrollment-check", async (
                EnrollmentCheckRequest? request,
                HttpContext context,
                EnrollmentStore enrollments,
                CancellationToken cancellationToken) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context))
                {
                    return Results.StatusCode(StatusCodes.Status403Forbidden);
                }

                if (request?.EnrollmentToken is not { Length: 64 })
                {
                    return Results.BadRequest();
                }

                return await enrollments.IsTokenUsableAsync(request.EnrollmentToken, cancellationToken)
                    ? Results.NoContent() : Results.StatusCode(StatusCodes.Status410Gone);
            })
            .AllowAnonymous()
            .RequireRateLimiting("enrollment")
            .WithMetadata(new RequestSizeLimitAttribute(16 * 1024));

        app.MapPost("/api/agent/inventory", async (
                InventoryReport? report,
                HttpContext context,
                InventoryStore inventories,
                EnrollmentStore enrollments,
                CancellationToken cancellationToken) =>
            {
                if (!IsLocalOrHttps(context))
                {
                    return Results.StatusCode(StatusCodes.Status403Forbidden);
                }

                if (!IsValidInventory(report))
                {
                    return Results.BadRequest();
                }

                var authorization = context.Request.Headers.Authorization.ToString();
                if (!TryReadAgentCredential(authorization, out var endpointId, out var credential) ||
                    endpointId != report!.EndpointId)
                {
                    return Results.Unauthorized();
                }

                if (!await enrollments.AuthenticateEndpointAsync(
                        endpointId, credential, cancellationToken))
                {
                    return Results.Unauthorized();
                }

                await inventories.RecordLatestAsync(report, cancellationToken);
                return Results.NoContent();
            })
            .AllowAnonymous()
            .RequireRateLimiting("inventory")
            .WithMetadata(new RequestSizeLimitAttribute(16 * 1024));

        app.MapPost("/api/agent/security-events", async (
                HttpContext context,
                EnrollmentStore enrollments,
                SecurityEventStore events,
                ILogger<SecurityEventStore> logger,
                CancellationToken cancellationToken) =>
            {
                if (!IsLocalOrHttps(context))
                {
                    return Results.StatusCode(StatusCodes.Status403Forbidden);
                }

                // Authenticate before any body byte is read, so anonymous callers cannot make Core parse a batch.
                if (!TryReadAgentCredential(context.Request.Headers.Authorization.ToString(),
                        out var endpointId, out var credential) ||
                    !await enrollments.AuthenticateEndpointAsync(endpointId, credential, cancellationToken))
                {
                    return Results.Unauthorized();
                }

                // Bodies and parser messages are never logged; only the endpoint and status code.
                var read = await SecurityEventRequestReader.ReadAsync(context.Request, cancellationToken);
                if (read.ErrorStatus is { } status)
                {
                    logger.LogWarning("Security event batch from endpoint {EndpointId} rejected with HTTP {StatusCode}",
                        endpointId, status);
                    return Results.StatusCode(status);
                }

                if (read.Batch!.EndpointId != endpointId)
                {
                    return Results.Unauthorized();
                }

                if (!SecurityEventContract.IsValidEnvelope(read.Batch))
                {
                    logger.LogWarning("Security event batch from endpoint {EndpointId} rejected with HTTP {StatusCode}",
                        endpointId, StatusCodes.Status400BadRequest);
                    return Results.BadRequest();
                }

                // No license or Safe Mode gate: event collection is local monitoring.
                var result = await events.RecordAsync(endpointId, read.Batch, cancellationToken);
                if (result.Rejected > 0)
                {
                    logger.LogWarning("Security event batch from endpoint {EndpointId}: {Rejected} items rejected",
                        endpointId, result.Rejected);
                }

                return Results.Ok(result);
            })
            .AllowAnonymous()
            .RequireRateLimiting("security-events")
            .WithMetadata(new RequestSizeLimitAttribute(SecurityEventContract.MaxRequestBytes));

        app.MapPost("/api/agent/security-telemetry", async (
                HttpContext context,
                EnrollmentStore enrollments,
                EndpointTelemetryStore telemetry,
                TimeProvider time,
                ILogger<EndpointTelemetryStore> logger,
                CancellationToken cancellationToken) =>
            {
                if (!IsLocalOrHttps(context))
                {
                    return Results.StatusCode(StatusCodes.Status403Forbidden);
                }

                // Authenticate before any body byte is read, so anonymous callers cannot make Core parse a report.
                if (!TryReadAgentCredential(context.Request.Headers.Authorization.ToString(),
                        out var endpointId, out var credential) ||
                    !await enrollments.AuthenticateEndpointAsync(endpointId, credential, cancellationToken))
                {
                    return Results.Unauthorized();
                }

                // Bodies and parser messages are never logged; only the endpoint and status code.
                var read = await AgentJsonRequestReader.ReadAsync<EndpointTelemetryReport>(context.Request,
                    EndpointTelemetryContract.MaxRequestBytes, EndpointTelemetryContract.Json, cancellationToken);
                if (read.ErrorStatus is { } status)
                {
                    logger.LogWarning("Endpoint telemetry from endpoint {EndpointId} rejected with HTTP {StatusCode}",
                        endpointId, status);
                    return Results.StatusCode(status);
                }

                if (read.Value!.EndpointId != endpointId)
                {
                    return Results.Unauthorized();
                }

                if (!EndpointTelemetryContract.IsValidIgnoringClock(read.Value))
                {
                    logger.LogWarning("Endpoint telemetry from endpoint {EndpointId} rejected with HTTP {StatusCode}",
                        endpointId, StatusCodes.Status400BadRequest);
                    return Results.BadRequest();
                }

                // A valid report from a clock ahead of Core's is transient, not incompatible: the Agent retries after five minutes.
                if (!EndpointTelemetryContract.IsValid(read.Value, time.GetUtcNow()))
                {
                    logger.LogWarning("Endpoint telemetry from endpoint {EndpointId} rejected with HTTP {StatusCode}",
                        endpointId, StatusCodes.Status422UnprocessableEntity);
                    return Results.StatusCode(StatusCodes.Status422UnprocessableEntity);
                }

                // An older report than the stored one is acknowledged without change, like inventory.
                await telemetry.RecordLatestAsync(read.Value, cancellationToken);
                return Results.NoContent();
            })
            .AllowAnonymous()
            .RequireRateLimiting("security-telemetry")
            .WithMetadata(new RequestSizeLimitAttribute(EndpointTelemetryContract.MaxRequestBytes));

        app.MapPost(WindowsMaintenanceEndpoints.IngestRoute, async (
                HttpContext context, EnrollmentStore enrollments, WindowsMaintenanceStore maintenance, TimeProvider time,
                CancellationToken cancellationToken) =>
            {
                if (!IsLocalOrHttps(context)) return Results.StatusCode(StatusCodes.Status403Forbidden);
                if (!TryReadAgentCredential(context.Request.Headers.Authorization.ToString(),
                        out var endpointId, out var credential) ||
                    !await enrollments.AuthenticateEndpointAsync(endpointId, credential, cancellationToken))
                    return Results.Unauthorized();

                var read = await AgentJsonRequestReader.ReadAsync<WindowsMaintenanceReport>(context.Request,
                    WindowsMaintenanceContract.MaximumRequestBytes, WindowsMaintenanceContract.Json, cancellationToken);
                if (read.ErrorStatus is { } status) return Results.StatusCode(status);
                var report = read.Value!;
                if (report.EndpointId != endpointId) return Results.Unauthorized();
                if (!WindowsMaintenanceContract.IsValidIgnoringClock(report)) return Results.BadRequest();
                var receivedUtc = time.GetUtcNow();
                if (!WindowsMaintenanceContract.IsValid(report, receivedUtc))
                    return Results.StatusCode(StatusCodes.Status422UnprocessableEntity);

                await maintenance.RecordLatestAsync(report, receivedUtc, cancellationToken);
                return Results.NoContent();
            })
            .AllowAnonymous()
            .RequireRateLimiting("windows-maintenance")
            .WithMetadata(new RequestSizeLimitAttribute(WindowsMaintenanceContract.MaximumRequestBytes));

        // MVP-7: this release's signed Agent package for enrolled Agents. Core serves it unchanged; the Agent
        // computer's SYSTEM updater verifies its signature and version before installing it.
        app.MapGet("/api/agent/update/manifest", async (
                HttpContext context,
                EnrollmentStore enrollments,
                AgentUpdatePackage update,
                CancellationToken cancellationToken) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context)) return Results.StatusCode(StatusCodes.Status403Forbidden);
                if (!TryReadAgentCredential(context.Request.Headers.Authorization.ToString(), out var endpointId, out var credential) ||
                    !await enrollments.AuthenticateEndpointAsync(endpointId, credential, cancellationToken))
                    return Results.Unauthorized();
                var manifest = await update.ReadManifestAsync(cancellationToken);
                return manifest is null ? Results.NotFound() : Results.Bytes(manifest, "application/json");
            })
            .AllowAnonymous()
            .RequireRateLimiting("agent-update");

        app.MapGet("/api/agent/update/package", async (
                HttpContext context,
                EnrollmentStore enrollments,
                AgentUpdatePackage update,
                CancellationToken cancellationToken) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context)) return Results.StatusCode(StatusCodes.Status403Forbidden);
                if (!TryReadAgentCredential(context.Request.Headers.Authorization.ToString(), out var endpointId, out var credential) ||
                    !await enrollments.AuthenticateEndpointAsync(endpointId, credential, cancellationToken))
                    return Results.Unauthorized();
                return update.PackagePath is { } path ? Results.File(path, "application/zip") : Results.NotFound();
            })
            .AllowAnonymous()
            .RequireRateLimiting("agent-update");

        // Addresses, port and certificate fingerprint an administrator compares with an Agent's pin.
        app.MapGet("/api/admin/local-network", (HttpContext context, LocalNetworkState localNetwork) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                return IsLocalOrHttps(context)
                    ? (IResult)Results.Ok(LocalNetworkView.From(localNetwork))
                    : Results.StatusCode(StatusCodes.Status403Forbidden);
            })
            .RequireAuthorization();

        app.MapGet("/api/admin/devices", async (
                HttpContext context,
                DeviceReadStore devices,
                CancellationToken cancellationToken) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context))
                {
                    return Results.StatusCode(StatusCodes.Status403Forbidden);
                }

                return Results.Ok(await devices.ListAsync(cancellationToken));
            })
            .RequireAuthorization(OperatorAccessEndpoints.ReadPolicy);

        app.MapGet("/api/admin/devices/{endpointId:guid}", async (
                Guid endpointId,
                HttpContext context,
                DeviceReadStore devices,
                CancellationToken cancellationToken) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context))
                {
                    return Results.StatusCode(StatusCodes.Status403Forbidden);
                }

                var device = await devices.FindAsync(endpointId, cancellationToken);
                return device is null ? Results.NotFound() : Results.Ok(device);
            })
            .RequireAuthorization(OperatorAccessEndpoints.ReadPolicy);

        // Status only (states, counters, record numbers and gap metadata), never observation content.
        app.MapGet("/api/admin/devices/{endpointId:guid}/event-sources", async (
                Guid endpointId,
                HttpContext context,
                DeviceReadStore devices,
                SecurityEventStore events,
                CancellationToken cancellationToken) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context))
                {
                    return Results.StatusCode(StatusCodes.Status403Forbidden);
                }

                if (await devices.FindAsync(endpointId, cancellationToken) is null)
                {
                    return Results.NotFound();
                }

                return Results.Ok(await events.GetSourcesViewAsync(endpointId, cancellationToken));
            })
            .RequireAuthorization(OperatorAccessEndpoints.ReadPolicy);

        // Safe malware metadata only: no raw observation, file path, account or event XML.
        app.MapGet("/api/admin/devices/{endpointId:guid}/defender-detections", async (
                Guid endpointId,
                int? offset,
                int? limit,
                HttpContext context,
                DeviceReadStore devices,
                DefenderDetectionReadStore detections,
                CancellationToken cancellationToken) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context)) return Results.StatusCode(StatusCodes.Status403Forbidden);
                var pageOffset = offset ?? 0;
                var pageLimit = limit ?? DefenderDetectionContract.DefaultLimit;
                if (pageOffset is < 0 or > DefenderDetectionContract.MaximumOffset ||
                    pageLimit is < 1 or > DefenderDetectionContract.MaximumLimit)
                    return Results.BadRequest();
                if (await devices.FindAsync(endpointId, cancellationToken) is null) return Results.NotFound();
                return Results.Ok(await detections.ReadAsync(endpointId, pageOffset, pageLimit, cancellationToken));
            })
            .RequireAuthorization(OperatorAccessEndpoints.ReadPolicy);

        app.MapGet("/api/admin/devices/{endpointId:guid}/alerts", async (
                Guid endpointId,
                HttpContext context,
                DeviceReadStore devices,
                InventoryStore inventories,
                RuleEngine rules,
                CancellationToken cancellationToken) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context))
                {
                    return Results.StatusCode(StatusCodes.Status403Forbidden);
                }

                if (await devices.FindAsync(endpointId, cancellationToken) is null)
                {
                    return Results.NotFound();
                }

                var inventory = await inventories.FindLatestAsync(endpointId, cancellationToken);
                // Derive current findings from the newest accepted snapshot. Keeping the
                // observation time makes stale data visible and repeat reads deterministic.
                return Results.Ok(new
                {
                    endpointId,
                    observedUtc = inventory?.CollectedUtc,
                    alerts = inventory is null
                        ? Array.Empty<SecurityAlert>()
                        : rules.Evaluate(EndpointState.FromInventory(inventory))
                });
            })
            .RequireAuthorization(OperatorAccessEndpoints.ReadPolicy);

        app.MapGet("/api/admin/risk", async (
                HttpContext context,
                RiskReadStore risk,
                CancellationToken cancellationToken) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context))
                {
                    return Results.StatusCode(StatusCodes.Status403Forbidden);
                }

                if (!TryReadRiskQuery(context.Request.Query, out var offset, out var limit))
                {
                    return Results.BadRequest();
                }

                return Results.Ok(await risk.ListAsync(offset, limit, cancellationToken));
            })
            .RequireAuthorization(OperatorAccessEndpoints.ReadPolicy);

        app.MapGet("/api/admin/devices/{endpointId:guid}/risk", async (
                Guid endpointId,
                HttpContext context,
                RiskReadStore risk,
                CancellationToken cancellationToken) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context))
                {
                    return Results.StatusCode(StatusCodes.Status403Forbidden);
                }

                var result = await risk.FindAsync(endpointId, cancellationToken);
                return result is null ? Results.NotFound() : Results.Ok(result);
            })
            .RequireAuthorization(OperatorAccessEndpoints.ReadPolicy);

        // TASK-032: the Risk Register. Business records only: saving, accepting or closing one never changes an alert,
        // a detection rule or a technical score. Writes name the version the administrator reviewed.
        app.MapGet("/api/admin/risk-register", async (HttpContext context, RiskRegisterStore register, CancellationToken cancellationToken) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context)) return Results.StatusCode(StatusCodes.Status403Forbidden);
                if (!RiskRegisterRequests.TryReadQuery(context.Request.Query, out var query)) return Results.BadRequest();
                return Results.Ok(await register.ListAsync(query, cancellationToken));
            })
            .RequireAuthorization();

        app.MapGet("/api/admin/risk-register/{riskId:guid}", async (Guid riskId, HttpContext context, RiskRegisterStore register,
                CancellationToken cancellationToken) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context)) return Results.StatusCode(StatusCodes.Status403Forbidden);
                if (context.Request.Query.Count != 0) return Results.BadRequest();
                return await register.FindAsync(riskId, cancellationToken) is { } record ? Results.Ok(record) : Results.NotFound();
            })
            .RequireAuthorization();

        app.MapPost("/api/admin/risk-register", async (RiskRecordInput? request, HttpContext context, RiskRegisterStore register,
                CancellationToken cancellationToken) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context)) return Results.StatusCode(StatusCodes.Status403Forbidden);
                if (request is null) return Results.BadRequest();
                if (context.User.FindFirstValue(ClaimTypes.NameIdentifier) is not { Length: > 0 } actor || string.IsNullOrWhiteSpace(actor))
                    return Results.Unauthorized();
                return RiskRegisterResponse(await register.CreateAsync(request, actor, cancellationToken), created: true);
            })
            .RequireAuthorization().WithAudit("risk.create", "risk")
            .WithMetadata(new RequestSizeLimitAttribute(RiskRegisterPolicy.MaximumRequestBytes));

        app.MapPut("/api/admin/risk-register/{riskId:guid}", async (Guid riskId, UpdateRiskRecordRequest? request, HttpContext context,
                RiskRegisterStore register, CancellationToken cancellationToken) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context)) return Results.StatusCode(StatusCodes.Status403Forbidden);
                if (request is not { ExpectedVersion: >= 1, Record: { } record }) return Results.BadRequest();
                if (context.User.FindFirstValue(ClaimTypes.NameIdentifier) is not { Length: > 0 } actor || string.IsNullOrWhiteSpace(actor))
                    return Results.Unauthorized();
                return RiskRegisterResponse(await register.UpdateAsync(riskId, request.ExpectedVersion, record, actor, cancellationToken), created: false);
            })
            .RequireAuthorization().WithAudit("risk.edit", "risk", "riskId")
            .WithMetadata(new RequestSizeLimitAttribute(RiskRegisterPolicy.MaximumRequestBytes));

        app.MapPost("/api/admin/risk-register/{riskId:guid}/review", async (Guid riskId, ReviewRiskRecordRequest? request, HttpContext context,
                RiskRegisterStore register, CancellationToken cancellationToken) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context)) return Results.StatusCode(StatusCodes.Status403Forbidden);
                if (request is not { ExpectedVersion: >= 1 }) return Results.BadRequest();
                if (context.User.FindFirstValue(ClaimTypes.NameIdentifier) is not { Length: > 0 } actor || string.IsNullOrWhiteSpace(actor))
                    return Results.Unauthorized();
                return RiskRegisterResponse(await register.ReviewAsync(riskId, request.ExpectedVersion, request.NextReviewDate, request.Note, actor,
                    cancellationToken), created: false);
            })
            .RequireAuthorization().WithAudit("risk.review", "risk", "riskId")
            .WithMetadata(new RequestSizeLimitAttribute(8 * 1024));

        // MVP-2 "Add computers": addresses a code may carry, batches of one-use codes, unused codes and revocation.
        app.MapGet("/api/admin/enrollment-options", async (HttpContext context, LocalNetworkState localNetwork, CancellationToken cancellationToken) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context))
                {
                    return Results.StatusCode(StatusCodes.Status403Forbidden);
                }

                return Results.Ok(await EnrollmentCodeOptions.BuildAsync(localNetwork, cancellationToken));
            })
            .RequireAuthorization();

        app.MapPost("/api/admin/enrollment-codes", async (
                EnrollmentCodeRequest? request,
                HttpContext context,
                LocalNetworkState localNetwork,
                EnrollmentStore enrollments,
                CancellationToken cancellationToken) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context))
                {
                    return Results.StatusCode(StatusCodes.Status403Forbidden);
                }

                if (request is null || request.Count is < 1 or > EnrollmentStore.MaximumCodesPerBatch ||
                    request.ValidityHours < EnrollmentStore.MinimumCodeLifetime.TotalHours ||
                    request.ValidityHours > EnrollmentStore.MaximumCodeLifetime.TotalHours)
                {
                    return Results.BadRequest();
                }

                var options = await EnrollmentCodeOptions.BuildAsync(localNetwork, cancellationToken);
                if (!options.Available || localNetwork.Options is not { } network)
                {
                    return Results.Conflict();
                }

                if (request.Address is null || !options.Addresses.Any(address => address.Value == request.Address))
                {
                    return Results.BadRequest();
                }

                var issued = await enrollments.IssueCodesAsync(request.Count, TimeSpan.FromHours(request.ValidityHours), cancellationToken);
                return EnrollmentCodeResult(issued, request.Address, network);
            })
            .RequireAuthorization().WithAudit("enrollment.issue", "enrollment-code")
            .WithMetadata(new RequestSizeLimitAttribute(16 * 1024));

        app.MapGet("/api/admin/enrollment-codes", async (HttpContext context, EnrollmentStore enrollments, CancellationToken cancellationToken) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context))
                {
                    return Results.StatusCode(StatusCodes.Status403Forbidden);
                }

                return Results.Ok(new UnusedEnrollmentCodes(await enrollments.ListUnusedCodesAsync(cancellationToken)));
            })
            .RequireAuthorization();

        app.MapDelete("/api/admin/enrollment-codes/{id:guid}", async (
                Guid id, HttpContext context, EnrollmentStore enrollments, CancellationToken cancellationToken) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context))
                {
                    return Results.StatusCode(StatusCodes.Status403Forbidden);
                }

                return await enrollments.RevokeCodeAsync(id, cancellationToken) ? Results.NoContent() : Results.NotFound();
            })
            .RequireAuthorization().WithAudit("enrollment.revoke", "enrollment-code", "id");

        // "Remove computer": revokes the endpoint's Agent credential and hides it; its history is kept.
        app.MapDelete("/api/admin/devices/{endpointId:guid}", async (
                Guid endpointId, HttpContext context, EnrollmentStore enrollments, CancellationToken cancellationToken) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context))
                {
                    return Results.StatusCode(StatusCodes.Status403Forbidden);
                }

                return await enrollments.RemoveEndpointAsync(endpointId, cancellationToken) switch
                {
                    EndpointRemoval.Removed => Results.NoContent(),
                    // The central computer's own Agent enrolled over loopback and could never enroll again.
                    EndpointRemoval.CentralComputer => Results.Conflict(),
                    _ => Results.NotFound()
                };
            })
            .RequireAuthorization().WithAudit("device.retire", "device", "endpointId");

        app.MapPost("/api/admin/enrollment-tokens", async (
                HttpContext context,
                EnrollmentStore enrollments,
                CancellationToken cancellationToken) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context))
                {
                    return Results.StatusCode(StatusCodes.Status403Forbidden);
                }

                return Results.Ok(await enrollments.IssueTokenAsync(cancellationToken: cancellationToken));
            })
            .RequireAuthorization().WithAudit("enrollment.legacy.issue");

        app.MapGet("/api/admin/alerts", async (
                HttpContext context,
                AlertStore alerts,
                CancellationToken cancellationToken) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context))
                {
                    return Results.StatusCode(StatusCodes.Status403Forbidden);
                }

                if (!TryReadAlertQuery(context.Request.Query, out var severity, out var status, out var endpointId,
                        out var offset, out var limit))
                {
                    return Results.BadRequest();
                }

                return Results.Ok(await alerts.ListAsync(severity, status, offset, limit, cancellationToken, endpointId));
            })
            .RequireAuthorization(OperatorAccessEndpoints.ReadPolicy);

        app.MapGet("/api/admin/alerts/{alertId:guid}", async (
                Guid alertId,
                HttpContext context,
                AlertStore alerts,
                CancellationToken cancellationToken) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context))
                {
                    return Results.StatusCode(StatusCodes.Status403Forbidden);
                }

                var alert = await alerts.FindAsync(alertId, cancellationToken);
                return alert is null ? Results.NotFound() : Results.Ok(alert);
            })
            .RequireAuthorization(OperatorAccessEndpoints.ReadPolicy);

        app.MapPut("/api/admin/alerts/{alertId:guid}/status", async (
                Guid alertId,
                UpdateAlertStatusRequest? request,
                HttpContext context,
                AlertStore alerts,
                CancellationToken cancellationToken) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context))
                {
                    return Results.StatusCode(StatusCodes.Status403Forbidden);
                }

                if (request is null || !AlertStore.IsValidStatus(request.Status) || request.ExpectedVersion < 1)
                {
                    return Results.BadRequest();
                }

                var actor = context.User.FindFirstValue(ClaimTypes.NameIdentifier);
                if (string.IsNullOrWhiteSpace(actor))
                {
                    return Results.Unauthorized();
                }

                var result = await alerts.UpdateStatusAsync(alertId, request.Status!, request.ExpectedVersion,
                    actor, cancellationToken);
                return result.Outcome switch
                {
                    AlertStatusUpdateOutcome.NotFound => (IResult)Results.NotFound(),
                    AlertStatusUpdateOutcome.Conflict => Results.Conflict(),
                    _ => Results.Ok(result.Alert)
                };
            })
            .RequireAuthorization(OperatorAccessEndpoints.WorkPolicy).WithAudit("alert.status", "alert", "alertId")
            .WithMetadata(new RequestSizeLimitAttribute(1024));

        app.MapPost("/api/admin/alerts/{alertId:guid}/explanation", async (
                Guid alertId, HttpContext context, AiExplanationService explanation,
                CancellationToken cancellationToken) =>
            {
                if (!IsLocalOrHttps(context)) return Results.StatusCode(StatusCodes.Status403Forbidden);
                // The caller selects a stored finding; no prompt, destination, or incident overrides are accepted.
                if (context.Request.Query.Count != 0 || context.Request.ContentLength > 0)
                    return Results.BadRequest();
                try
                {
                    if (await context.Request.Body.ReadAsync(new byte[1].AsMemory(), cancellationToken) != 0)
                        return Results.BadRequest();
                }
                catch (BadHttpRequestException) { return Results.StatusCode(StatusCodes.Status413PayloadTooLarge); }
                var result = await explanation.ExplainAsync(alertId, cancellationToken);
                return result.Outcome switch
                {
                    AiExplanationOutcome.Success => (IResult)Results.Ok(result.Response),
                    AiExplanationOutcome.Forbidden => Results.StatusCode(StatusCodes.Status403Forbidden),
                    AiExplanationOutcome.NotFound => Results.NotFound(),
                    AiExplanationOutcome.UnsupportedContext => Results.StatusCode(StatusCodes.Status422UnprocessableEntity),
                    _ => Results.StatusCode(StatusCodes.Status503ServiceUnavailable)
                };
            }).RequireAuthorization().WithAudit("alert.explanation", "alert", "alertId").RequireRateLimiting("ai-explanation")
            .WithMetadata(new RequestSizeLimitAttribute(1024));

        app.MapGet("/api/admin/license", async (HttpContext context, LicenseStateService licensing,
                CancellationToken cancellationToken) =>
            {
                if (!IsLocalOrHttps(context)) return Results.StatusCode(StatusCodes.Status403Forbidden);
                return Results.Ok(await licensing.GetAsync(cancellationToken));
            }).RequireAuthorization();

        // MVP-3 pilot license: verified offline when entered and whenever status is read; no network call.
        app.MapGet("/api/admin/license/pilot", async (HttpContext context, LicenseStateService licensing,
                CancellationToken cancellationToken) =>
            {
                if (!IsLocalOrHttps(context)) return Results.StatusCode(StatusCodes.Status403Forbidden);
                return Results.Ok(await licensing.GetPilotAsync(cancellationToken));
            }).RequireAuthorization();

        app.MapPost("/api/admin/license/pilot", async (PilotKeyRequest? request, HttpContext context, LicenseStateService licensing,
                CancellationToken cancellationToken) =>
            {
                if (!IsLocalOrHttps(context)) return Results.StatusCode(StatusCodes.Status403Forbidden);
                if (request?.Key is not { Length: > 0 and <= 2 * PilotLicenseFormat.MaxKeyLength } key) return Results.BadRequest();
                var result = await licensing.SetPilotKeyAsync(key, cancellationToken);
                return result.Outcome switch
                {
                    PilotKeyOutcome.Accepted => Results.Ok(result.Status),
                    PilotKeyOutcome.Expired => Results.Conflict(),
                    PilotKeyOutcome.Unavailable => Results.NotFound(),
                    _ => Results.BadRequest()
                };
            }).RequireAuthorization().WithAudit("license.pilot").RequireRateLimiting("license-verification")
            .WithMetadata(new RequestSizeLimitAttribute(4096));

        // MVP-7: the optional central update from the owner's update server; checking is off until enabled here.
        app.MapGet("/api/admin/updates", async (HttpContext context, CentralUpdateService updates,
                CancellationToken cancellationToken) =>
            {
                if (!IsLocalOrHttps(context)) return Results.StatusCode(StatusCodes.Status403Forbidden);
                context.Response.Headers.CacheControl = "no-store";
                return Results.Ok(await updates.GetStatusAsync(cancellationToken));
            }).RequireAuthorization();

        app.MapPost("/api/admin/updates/settings", async (CentralUpdateSettingsRequest? request, HttpContext context,
                CentralUpdateService updates, CancellationToken cancellationToken) =>
            {
                if (!IsLocalOrHttps(context)) return Results.StatusCode(StatusCodes.Status403Forbidden);
                if (request?.CheckEnabled is not { } checkEnabled || request.AutoInstall is not { } autoInstall) return Results.BadRequest();
                var status = await updates.SetSettingsAsync(checkEnabled, autoInstall, cancellationToken);
                return status is null ? Results.NotFound() : Results.Ok(status);
            }).RequireAuthorization().WithAudit("update.settings").WithMetadata(new RequestSizeLimitAttribute(1024));

        app.MapPost("/api/admin/updates/check", async (HttpContext context, CentralUpdateService updates,
                CancellationToken cancellationToken) =>
            {
                if (!IsLocalOrHttps(context)) return Results.StatusCode(StatusCodes.Status403Forbidden);
                if (context.Request.ContentLength > 0) return Results.BadRequest();
                // 409: this build has no update server, or an administrator has not enabled checking.
                var status = await updates.CheckNowAsync(cancellationToken);
                return status is null ? Results.Conflict() : Results.Ok(status);
            }).RequireAuthorization().WithAudit("update.check").WithMetadata(new RequestSizeLimitAttribute(1024));

        // TASK-030: vulnerability feed status (freshness and source attribution), import and one endpoint's assessment.
        app.MapGet("/api/admin/vulnerabilities", (HttpContext context, VulnerabilityService vulnerabilities) =>
            {
                if (!IsLocalOrHttps(context)) return Results.StatusCode(StatusCodes.Status403Forbidden);
                context.Response.Headers.CacheControl = "no-store";
                return Results.Ok(vulnerabilities.Status());
            }).RequireAuthorization();

        app.MapPost("/api/admin/vulnerabilities/feed", async (VulnerabilityFeedImportRequest? request, HttpContext context,
                VulnerabilityService vulnerabilities, CancellationToken cancellationToken) =>
            {
                if (!IsLocalOrHttps(context)) return Results.StatusCode(StatusCodes.Status403Forbidden);
                if (!VulnerabilityRequests.TryDecode(request, out var manifest, out var feed)) return Results.BadRequest();
                var (result, status) = await vulnerabilities.ImportAsync(manifest, feed, "import", cancellationToken);
                // 422: not signed for this installation or not intact; 409: not newer than the feed in use; 503: no trust built in.
                return result switch
                {
                    VulnerabilityImportResult.Imported => Results.Ok(status),
                    VulnerabilityImportResult.NotNewer => Results.Conflict(status),
                    VulnerabilityImportResult.Untrusted => Results.StatusCode(StatusCodes.Status503ServiceUnavailable),
                    _ => Results.UnprocessableEntity(status)
                };
            }).RequireAuthorization().WithAudit("vulnerability.feed").WithMetadata(new RequestSizeLimitAttribute(VulnerabilityRequests.MaximumImportRequestBytes));

        app.MapGet("/api/admin/devices/{endpointId:guid}/vulnerabilities", async (Guid endpointId, HttpContext context,
                VulnerabilityService vulnerabilities, DeviceReadStore devices, CancellationToken cancellationToken) =>
            {
                if (!IsLocalOrHttps(context)) return Results.StatusCode(StatusCodes.Status403Forbidden);
                if (context.Request.Query.Count != 0) return Results.BadRequest();
                if (await devices.FindAsync(endpointId, cancellationToken) is null) return Results.NotFound();
                context.Response.Headers.CacheControl = "no-store";
                return Results.Ok(await vulnerabilities.AssessAsync(endpointId, cancellationToken));
            }).RequireAuthorization(OperatorAccessEndpoints.ReadPolicy);

        app.MapPost("/api/admin/license/renew", async (HttpContext context, LicenseStateService licensing,
                CancellationToken cancellationToken) =>
            {
                if (!IsLocalOrHttps(context)) return Results.StatusCode(StatusCodes.Status403Forbidden);
                // The caller cannot select a destination, identity, plan, features, or time.
                if (context.Request.Query.Count != 0 || context.Request.ContentLength > 0)
                    return Results.BadRequest();
                try
                {
                    if (await context.Request.Body.ReadAsync(new byte[1].AsMemory(), cancellationToken) != 0)
                        return Results.BadRequest();
                }
                catch (BadHttpRequestException) { return Results.StatusCode(StatusCodes.Status413PayloadTooLarge); }
                if (!licensing.Configured) return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
                return Results.Ok(await licensing.RenewAsync(cancellationToken));
            }).RequireAuthorization().WithAudit("license.renew").RequireRateLimiting("license-verification")
            .WithMetadata(new RequestSizeLimitAttribute(1024));

        app.MapGet("/api/admin/incidents/export", async (HttpContext context, AlertStore alerts,
                TimeProvider clock, CancellationToken cancellationToken) =>
            {
                if (!IsLocalOrHttps(context)) return Results.StatusCode(StatusCodes.Status403Forbidden);
                if (context.Request.Query.Keys.Any(key => key is not ("offset" or "limit")) ||
                    !TryReadRiskQuery(context.Request.Query, out var offset, out var limit))
                    return Results.BadRequest();
                // Emergency access has no licensing gate, in every state including failed renewal.
                return Results.Ok(await alerts.ExportAsync(offset, limit, clock.GetUtcNow(), cancellationToken));
            }).RequireAuthorization().WithAudit("incident.export");

        app.MapGet("/api/admin/reports/security", async (HttpContext context, SecurityReportReadStore reports,
                InstallationLanguageStore language, CancellationToken cancellationToken) =>
            {
                if (!IsLocalOrHttps(context)) return Results.StatusCode(StatusCodes.Status403Forbidden);
                var query = context.Request.Query;
                if (query.Count != 2 || query.Keys.Any(key => key is not ("from" or "to")) ||
                    query["from"].Count != 1 || query["to"].Count != 1 ||
                    !ReportPeriod.TryParse(query["from"][0], query["to"][0], out var period))
                    return Results.BadRequest();

                try
                {
                    // Local reporting is independent of cloud AI and optional licensing permissions.
                    var report = await reports.GenerateAsync(period!, cancellationToken,
                        includeRiskHistory: IsLoopback(context.Connection.RemoteIpAddress));
                    var html = SecurityReportRenderer.Render(report, language.Current);
                    var filename = FormattableString.Invariant(
                        $"SentinelAI-security-report-{period!.From:yyyy-MM-dd}-{period.To:yyyy-MM-dd}.html");
                    return DownloadReport(context, html, filename);
                }
                catch (ReportCapacityException)
                {
                    return Results.Problem(statusCode: StatusCodes.Status422UnprocessableEntity,
                        title: "The report dataset exceeds local generation limits.");
                }
            }).RequireAuthorization().WithAudit("report.generate");

        app.MapGet(PilotReportRoute, async (HttpContext context, PilotReportReadStore reports,
                InstallationLanguageStore language, CancellationToken cancellationToken) =>
            {
                var query = context.Request.Query;
                if (query.Count != 5 || query.Any(parameter => parameter.Key is not
                        ("variant" or "baselineFrom" or "baselineTo" or "from" or "to") || parameter.Value.Count != 1) ||
                    query["variant"][0] is not ("executive" or "technical") ||
                    !ReportPeriod.TryParse(query["baselineFrom"][0], query["baselineTo"][0], out var baseline) ||
                    !ReportPeriod.TryParse(query["from"][0], query["to"][0], out var evaluation) ||
                    !PilotReportReadStore.IsValidPeriods(baseline, evaluation))
                    return Results.BadRequest();

                var variant = query["variant"][0];
                try
                {
                    var report = await reports.GenerateAsync(baseline!, evaluation!, cancellationToken);
                    var html = SecurityReportRenderer.RenderPilot(report, variant == "technical", language.Current);
                    var filename = FormattableString.Invariant(
                        $"sentinelai-pilot-{variant}-{baseline!.From:yyyy-MM-dd}_{baseline.To:yyyy-MM-dd}-{evaluation!.From:yyyy-MM-dd}_{evaluation.To:yyyy-MM-dd}.html");
                    return DownloadReport(context, html, filename);
                }
                catch (ReportCapacityException)
                {
                    return Results.Problem(statusCode: StatusCodes.Status422UnprocessableEntity,
                        title: "The report dataset exceeds local generation limits.");
                }
            }).RequireAuthorization().WithAudit("report.generate");

        app.MapPost("/api/admin/license/verify", async (
                HttpContext context,
                LicenseVerificationService licensing,
                CancellationToken cancellationToken) =>
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!IsLocalOrHttps(context))
                {
                    return Results.StatusCode(StatusCodes.Status403Forbidden);
                }

                if (!licensing.Configured)
                {
                    return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
                }

                var request = await LicenseVerificationRequestReader.ReadAsync(
                    context.Request, cancellationToken);
                if (request.ErrorStatus is { } errorStatus)
                {
                    return Results.StatusCode(errorStatus);
                }

                var result = await licensing.VerifyAsync(request.Lease, cancellationToken);
                var status = result.Status switch
                {
                    LeaseVerificationStatus.Valid => "valid",
                    LeaseVerificationStatus.Expired => "expired",
                    LeaseVerificationStatus.NotYetValid => "notYetValid",
                    LeaseVerificationStatus.IdentityMismatch => "identityMismatch",
                    _ => "invalid"
                };
                return Results.Ok(new { status, result.Claims, result.KeyId });
            })
            .RequireAuthorization().WithAudit("license.verify")
            .RequireRateLimiting("license-verification")
            .WithMetadata(new RequestSizeLimitAttribute(LicenseVerificationRequestReader.MaximumRequestBytes));

        return app;
    }


    private static bool TryReadRiskQuery(IQueryCollection query, out int offset, out int limit)
    {
        offset = 0;
        limit = 50;
        if (query.TryGetValue("offset", out var offsetValues) &&
            (offsetValues.Count != 1 ||
             !int.TryParse(offsetValues[0], NumberStyles.None, CultureInfo.InvariantCulture, out offset)))
        {
            return false;
        }

        if (query.TryGetValue("limit", out var limitValues) &&
            (limitValues.Count != 1 ||
             !int.TryParse(limitValues[0], NumberStyles.None, CultureInfo.InvariantCulture, out limit)))
        {
            return false;
        }

        return offset >= 0 && limit is >= 1 and <= 200;
    }

    private static bool TryReadAlertQuery(
        IQueryCollection query,
        out string? severity,
        out string? status,
        out Guid? endpointId,
        out int offset,
        out int limit)
    {
        severity = null;
        status = null;
        endpointId = null;
        offset = 0;
        limit = 50;
        if (query.TryGetValue("severity", out var severityValues))
        {
            if (severityValues.Count != 1 || !AlertStore.IsValidSeverity(severityValues[0])) return false;
            severity = severityValues[0];
        }

        if (query.TryGetValue("status", out var statusValues))
        {
            if (statusValues.Count != 1 || !AlertStore.IsValidStatus(statusValues[0])) return false;
            status = statusValues[0];
        }

        if (query.TryGetValue("endpointId", out var endpointValues))
        {
            if (endpointValues.Count != 1 || endpointValues[0]?.Length != 36 ||
                !Guid.TryParseExact(endpointValues[0], "D", out var parsedEndpointId) ||
                parsedEndpointId == Guid.Empty) return false;
            endpointId = parsedEndpointId;
        }

        if (query.TryGetValue("offset", out var offsetValues) &&
            (offsetValues.Count != 1 ||
             !int.TryParse(offsetValues[0], NumberStyles.None, CultureInfo.InvariantCulture, out offset)))
        {
            return false;
        }

        if (query.TryGetValue("limit", out var limitValues) &&
            (limitValues.Count != 1 ||
             !int.TryParse(limitValues[0], NumberStyles.None, CultureInfo.InvariantCulture, out limit)))
        {
            return false;
        }

        return offset >= 0 && limit is >= 1 and <= 200;
    }

    private static bool IsValidInventory(InventoryReport? report)
    {
        if (report is null || report.EndpointId == Guid.Empty ||
            report.CollectedUtc.Offset != TimeSpan.Zero ||
            report.CollectedUtc <= DateTimeOffset.UnixEpoch ||
            report.CollectedUtc > DateTimeOffset.UtcNow.AddMinutes(5) ||
            !IsValidText(report.AgentVersion, 64) ||
            !IsValidText(report.Hostname, 255) ||
            !IsValidText(report.OsName, 128) ||
            !IsValidText(report.OsVersion, 128) ||
            report.OsDisplayVersion is not null && !IsValidText(report.OsDisplayVersion, 32) ||
            report.OsInstallationType is not null && !IsValidText(report.OsInstallationType, 32) ||
            !IsValidText(report.Architecture, 32) ||
            report.Cpu is null ||
            report.Cpu.LogicalProcessorCount is < 1 or > 1024 ||
            report.Cpu.Model is not null && !IsValidText(report.Cpu.Model, 256) ||
            report.InstalledRamBytes is <= 0 ||
            report.Disks is null or { Count: > 32 } ||
            report.SecurityPosture is null)
        {
            return false;
        }

        var configuration = report.SecurityPosture.Configuration;
        if (configuration is not null &&
            (configuration.AdminConsentPromptBehavior is < 0 or > 5 ||
             configuration.RdpSecurityLayer is < 0 or > 2 ||
             configuration.RdpMinimumEncryptionLevel is < 1 or > 4))
        {
            return false;
        }

        return report.Disks.All(disk =>
            disk is not null &&
            IsValidText(disk.Name, 256) &&
            disk.TotalBytes > 0 &&
            disk.AvailableBytes >= 0 &&
            disk.AvailableBytes <= disk.TotalBytes);
    }

    private static bool IsValidText(string? value, int maxLength) =>
        !string.IsNullOrWhiteSpace(value) &&
        value.Length <= maxLength &&
        !value.Any(char.IsControl);

    // 201/200 with the record, 404, 409 when it changed since the administrator read it, 422 with field error codes.
    private static IResult RiskRegisterResponse(RiskRegisterResult result, bool created) => result.Outcome switch
    {
        RiskRegisterOutcome.Saved when created => Results.Created($"/api/admin/risk-register/{result.Record!.RiskId:D}", result.Record),
        RiskRegisterOutcome.Saved => Results.Ok(result.Record),
        RiskRegisterOutcome.NotFound => Results.NotFound(),
        RiskRegisterOutcome.Conflict => Results.Conflict(),
        _ => Results.UnprocessableEntity(new RiskValidationResponse(result.Errors ?? []))
    };

    internal static IResult EnrollmentCodeResult(IReadOnlyList<IssuedEnrollmentCode> issued, string address, LocalNetworkOptions network) =>
        Results.Ok(new EnrollmentCodeBatch(issued.Select(code => new EnrollmentCodeItem(code.Id,
            new SentinelAI.Enrollment.EnrollmentCode(address, network.Port, network.CertificateSha256, code.Token).Encode(),
            code.ExpiresUtc)).ToArray()));

    private static IResult DownloadReport(HttpContext context, string html, string filename)
    {
        const int maximumBytes = 8 * 1024 * 1024;
        if (System.Text.Encoding.UTF8.GetByteCount(html) > maximumBytes)
            return Results.Problem(statusCode: StatusCodes.Status422UnprocessableEntity,
                title: "The report exceeds local generation limits.");
        context.Response.Headers["Content-Security-Policy"] =
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'none'; " +
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";
        context.Response.Headers["X-Content-Type-Options"] = "nosniff";
        return Results.File(System.Text.Encoding.UTF8.GetBytes(html), "text/html; charset=utf-8", filename);
    }

    private static bool IsLocalOrHttps(HttpContext context) =>
        context.Request.IsHttps || IsLoopback(context.Connection.RemoteIpAddress);

    private static bool IsLoopback(IPAddress? address) =>
        address is not null &&
        (IPAddress.IsLoopback(address) ||
         address.IsIPv4MappedToIPv6 && IPAddress.IsLoopback(address.MapToIPv4()));

    private static bool TryReadAgentCredential(
        string authorization,
        out Guid endpointId,
        out string credential)
    {
        endpointId = Guid.Empty;
        credential = string.Empty;
        if (!AuthenticationHeaderValue.TryParse(authorization, out var header) ||
            !string.Equals(header.Scheme, "SentinelAgent", StringComparison.OrdinalIgnoreCase) ||
            header.Parameter is null)
        {
            return false;
        }

        var separator = header.Parameter.IndexOf('.');
        if (separator < 0 ||
            !Guid.TryParseExact(header.Parameter.AsSpan(0, separator), "D", out endpointId))
        {
            return false;
        }

        credential = header.Parameter[(separator + 1)..];
        return credential.Length == 64;
    }
}
