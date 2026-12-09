using System.Globalization;
using System.Security.Cryptography;

namespace SentinelAI.Desktop.Foundation;

public enum ReportKind { Security, PilotExecutive, PilotTechnical }

public sealed record ReportKindChoice(ReportKind Kind, string Label);

public sealed record ReportDateRange(DateOnly From, DateOnly To)
{
    public bool IsValid => From <= To && To < DateOnly.MaxValue && To.DayNumber - From.DayNumber < 366;
    public string SuggestedFileName => FormattableString.Invariant(
        $"SentinelAI-security-report-{From:yyyy-MM-dd}-{To:yyyy-MM-dd}.html");
    public string DisplayText => From.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) + " through " +
        To.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) + " (inclusive UTC dates)";

    internal static bool AreValidPilotPeriods(ReportDateRange? baseline, ReportDateRange? evaluation) =>
        baseline is { IsValid: true } && evaluation is { IsValid: true } && baseline.To < evaluation.From &&
        baseline.To.DayNumber - baseline.From.DayNumber < 90 && evaluation.To.DayNumber - evaluation.From.DayNumber < 90;
}

/// <summary>Owned Core HTML bytes for explicit saving; never rendered by Desktop.</summary>
public sealed class SecurityReportDocument : IDisposable
{
    public const int MaximumBytes = 8 * 1024 * 1024;
    private readonly object _gate = new();
    private byte[]? _content;
    public ReportKind Kind { get; }
    public ReportDateRange? Baseline { get; }
    public ReportDateRange Period { get; }
    public string SuggestedFileName => Baseline is { } baseline
        ? FormattableString.Invariant(
            $"sentinelai-pilot-{Kind.PilotVariant()}-{baseline.From:yyyy-MM-dd}_{baseline.To:yyyy-MM-dd}-{Period.From:yyyy-MM-dd}_{Period.To:yyyy-MM-dd}.html")
        : Period.SuggestedFileName;
    public int ByteCount { get { lock (_gate) return _content?.Length ?? 0; } }

    public SecurityReportDocument(ReportDateRange period, ReadOnlySpan<byte> content) : this(ReportKind.Security, null, period, content) { }

    public SecurityReportDocument(ReportKind kind, ReportDateRange? baseline, ReportDateRange period, ReadOnlySpan<byte> content)
    {
        ArgumentNullException.ThrowIfNull(period);
        var datesValid = kind == ReportKind.Security ? baseline is null && period.IsValid
            : kind.PilotVariant() is not null && ReportDateRange.AreValidPilotPeriods(baseline, period);
        if (!datesValid || content.Length is < 1 or > MaximumBytes)
            throw new ArgumentException("A valid bounded report is required.");
        Kind = kind;
        Baseline = baseline;
        Period = period;
        _content = content.ToArray();
    }

    // A saver takes a temporary owned copy only after destination confirmation,
    // checks cancellation and erases that copy after its write completes.
    public byte[] CopyContent()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_content is null, this);
            return _content!.ToArray();
        }
    }
    public void Dispose()
    {
        lock (_gate)
        {
            if (_content is null) return;
            CryptographicOperations.ZeroMemory(_content);
            _content = null;
        }
    }
}

public enum ReportOutcome
{
    Success, Unauthenticated, Unavailable, UntrustedConnection, InvalidResponse, InvalidPeriod, CapacityExceeded, TooLarge, Unsupported
}
public sealed record SecurityReportResult(ReportOutcome Outcome, SecurityReportDocument? Document = null);
public interface IReportsClient
{
    Task<SecurityReportResult> GenerateSecurityReportAsync(ReportDateRange period, CancellationToken cancellationToken);

    Task<SecurityReportResult> GeneratePilotReportAsync(ReportKind kind, ReportDateRange baseline, ReportDateRange period,
        CancellationToken cancellationToken) => Task.FromResult(new SecurityReportResult(ReportOutcome.Unsupported));
}
public enum ReportSaveOutcome { Saved, Cancelled, Failed }
public sealed record ReportSaveResult(ReportSaveOutcome Outcome, string? FileName = null);
public interface IReportSaveService
{
    Task<ReportSaveResult> SaveAsync(SecurityReportDocument document, CancellationToken cancellationToken);
}

internal static class ReportKindExtensions
{
    internal static string? PilotVariant(this ReportKind kind) => kind switch
    {
        ReportKind.PilotExecutive => "executive",
        ReportKind.PilotTechnical => "technical",
        _ => null
    };
}
