using System.Security.Cryptography;
using SentinelAI.Contracts.Auditing;

namespace SentinelAI.Desktop.Foundation;

public interface IAuditClient
{
    Task<DeviceReadResult<AuditPage>> GetAuditAsync(string? action, long? before, int limit, CancellationToken cancellationToken);
    Task<DiagnosticsResult> GenerateDiagnosticsAsync(CancellationToken cancellationToken);
}

public sealed record DiagnosticsResult(DeviceReadOutcome Outcome, DiagnosticsDocument? Document = null);

public interface IDiagnosticsSaveService
{
    Task<ReportSaveResult> SaveAsync(DiagnosticsDocument document, CancellationToken cancellationToken);
}

/// <summary>Owned support archive bytes. Desktop only writes them after the operator chooses a destination.</summary>
public sealed class DiagnosticsDocument : IDisposable
{
    private readonly object _gate = new();
    private byte[]? _content;

    public DiagnosticsDocument(ReadOnlySpan<byte> content)
    {
        if (content.Length is < 1 or > AuditContract.MaximumDiagnosticBytes)
            throw new ArgumentException("A bounded support package is required.", nameof(content));
        _content = content.ToArray();
    }

    public string SuggestedFileName => "SentinelAI-support.zip";
    public int ByteCount { get { lock (_gate) return _content?.Length ?? 0; } }

    public byte[] CopyContent()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_content is null, this);
            return _content!.ToArray();
        }
    }

    internal void Publish(Action move, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_content is null, this);
            cancellationToken.ThrowIfCancellationRequested();
            move();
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
