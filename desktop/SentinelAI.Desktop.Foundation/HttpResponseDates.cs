using System.Text.Json;

namespace SentinelAI.Desktop.Foundation;

public sealed partial class HttpAuthenticationClient
{
    private static DateTimeOffset? OptionalResponseUtcDate(JsonElement value) => value.ValueKind == JsonValueKind.Null ? null : ResponseUtcDate(value);
    private static DateTimeOffset ResponseUtcDate(JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.String || !(value.GetString()!.EndsWith('Z') || value.GetString()!.EndsWith("+00:00", StringComparison.Ordinal)) ||
            !value.TryGetDateTimeOffset(out var date) || date.Offset != TimeSpan.Zero) throw new InvalidResponseException();
        return date;
    }
}
