using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using SentinelAI.Contracts.WindowsControls;

namespace SentinelAI.Desktop.Foundation;

public interface IWindowsControlsClient
{
    Task<DeviceReadResult<WindowsControlView>> GetWindowsControlsAsync(Guid endpointId, int offset, int limit,
        CancellationToken cancellationToken);
}

public sealed partial class HttpAuthenticationClient : IWindowsControlsClient
{
    // At most fifty rows of two bounded lists of SIDs and a small set of typed control observations.
    private const int MaximumWindowsControlsBytes = 2 * 1024 * 1024;
    private static readonly JsonSerializerOptions WindowsControlReadJson = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false,
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        NumberHandling = JsonNumberHandling.Strict,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true,
        MaxDepth = 6
    };

    public Task<DeviceReadResult<WindowsControlView>> GetWindowsControlsAsync(Guid endpointId, int offset, int limit,
        CancellationToken cancellationToken)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(offset, WindowsControlContract.MaximumOffset);
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(limit, WindowsControlContract.MaximumPageSize);
        if (endpointId == Guid.Empty) throw new ArgumentException("An enrolled endpoint is required.", nameof(endpointId));

        var path = string.Create(CultureInfo.InvariantCulture, $"api/windows-controls/{endpointId:D}?offset={offset}&limit={limit}");
        return ReadDeviceResourceAsync(path, MaximumWindowsControlsBytes, root =>
        {
            var view = root.Deserialize<WindowsControlView>(WindowsControlReadJson);
            if (view is null || view.EndpointId != endpointId || view.Offset != offset || view.Limit != limit ||
                !WindowsControlContract.IsValid(view))
                throw new InvalidResponseException();
            return view;
        }, allowNotFound: true, cancellationToken);
    }
}
