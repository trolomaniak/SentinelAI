using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.Auditing;
using SentinelAI.Core.Persistence;

namespace SentinelAI.Core.Auditing;

/// <summary>Produces a local archive with a fixed set of fields. No file, log, or raw database row is exported.</summary>
internal sealed class SupportDiagnosticService(AdminStore admins, OperatorAuditStore audit, TimeProvider time,
    CoreHostingMode hosting, LocalNetworkState network, RiskScoringOptions risk)
{
    private const int SchemaVersion = 1;
    internal const int AuditWindowDays = 7;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private static readonly DateTimeOffset ZipTimestampUtc = new(1980, 1, 1, 0, 0, 0, TimeSpan.Zero);

    public async Task<byte[]?> CreateAsync(CancellationToken cancellationToken)
    {
        var now = time.GetUtcNow().ToUniversalTime();
        var coverage = await SupportDiagnosticCoverage.ReadAsync(admins, risk, now, cancellationToken);
        var auditReport = await ReadAuditAsync(now, cancellationToken);
        cancellationToken.ThrowIfCancellationRequested();

        var coreReport = new CoreReport(SchemaVersion, now, typeof(CoreHost).Assembly.GetName().Version?.ToString(),
            Environment.Version.ToString(), OperatingSystem.IsWindows() ? "windows" : "other",
            OperatingSystem.IsWindows() ? Environment.OSVersion.Version.ToString() : null,
            RuntimeInformation.OSArchitecture switch
            {
                Architecture.X86 => "x86",
                Architecture.X64 => "x64",
                Architecture.Arm => "arm",
                Architecture.Arm64 => "arm64",
                _ => "unknown"
            },
            hosting.IsWindowsService ? "windowsService" : "standalone",
            network.Options is null ? "notConfigured" : network.Listening ? "listening" : "notListening",
            coverage);

        var coreJson = JsonSerializer.SerializeToUtf8Bytes(coreReport, Json);
        var auditJson = JsonSerializer.SerializeToUtf8Bytes(auditReport, Json);
        if (coreJson.Length + (long)auditJson.Length > AuditContract.MaximumDiagnosticBytes)
        {
            return null;
        }

        using var buffer = new MemoryStream();
        using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
        {
            WriteEntry(zip, "core.json", coreJson);
            WriteEntry(zip, "audit-summary.json", auditJson);
        }

        return buffer.Length <= AuditContract.MaximumDiagnosticBytes ? buffer.ToArray() : null;
    }

    private async Task<AuditReport> ReadAuditAsync(DateTimeOffset now, CancellationToken cancellationToken)
    {
        var from = new DateTimeOffset(Math.Max(0, now.UtcTicks - TimeSpan.FromDays(AuditWindowDays).Ticks), TimeSpan.Zero);
        try
        {
            var groups = await audit.SummarizeAsync(from, now, cancellationToken);
            if (groups.Count <= AuditContract.Actions.Count * AuditContract.Outcomes.Count &&
                groups.All(group => AuditContract.IsAction(group.Action) && AuditContract.IsOutcome(group.Outcome) &&
                                    group.Count is > 0 and <= AuditContract.MaximumEntries))
            {
                return new AuditReport(SchemaVersion, from, now, "available", groups);
            }
        }
        catch (SqliteException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            // Return fixed availability so an unavailable database source cannot expose an exception or a path.
        }

        return new AuditReport(SchemaVersion, from, now, "unavailable", []);
    }

    private static void WriteEntry(ZipArchive zip, string name, ReadOnlySpan<byte> content)
    {
        var entry = zip.CreateEntry(name, CompressionLevel.Optimal);
        entry.LastWriteTime = ZipTimestampUtc;
        using var stream = entry.Open();
        stream.Write(content);
    }

    private sealed record CoreReport(int SchemaVersion, DateTimeOffset GeneratedUtc, string? CoreVersion,
        string RuntimeVersion, string Platform, string? WindowsVersion, string Architecture, string HostingMode,
        string AgentLanListener, SupportDiagnosticCoverageSnapshot Coverage);

    private sealed record AuditReport(int SchemaVersion, DateTimeOffset FromUtc, DateTimeOffset ThroughUtc,
        string Availability, IReadOnlyList<AuditActionCount> Groups);
}
