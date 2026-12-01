using SentinelAI.Contracts.DefenderDetections;

namespace SentinelAI.Desktop.Foundation;

/// <summary>Read-only, retained Microsoft Defender events from the selected endpoint.</summary>
public interface IDefenderDetectionsClient
{
    Task<DeviceReadResult<DefenderDetectionsView>> GetDefenderDetectionsAsync(Guid endpointId, int offset, int limit, CancellationToken cancellationToken);
}

public interface IDefenderResponseClient
{
    Task<DeviceReadResult<DefenderDetectionTimeline>> GetDefenderTimelineAsync(Guid endpointId, Guid detectionId,
        int offset, int limit, CancellationToken cancellationToken);

    Task<DeviceReadResult<DefenderCaseReference>> CreateDefenderCaseAsync(Guid endpointId, Guid detectionId,
        CancellationToken cancellationToken);
}
