using System.Text;

namespace SentinelAI.Contracts.Notifications;

public static class WebhookSigningKey
{
    public const int MinimumStoredBytes = 16;
    public const int MinimumNewBytes = 32;
    public const int MaximumBytes = 512;

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public static bool IsValidNew(ReadOnlySpan<char> value)
    {
        if (value.Length > MaximumBytes) return false;
        foreach (var character in value)
            if (char.IsControl(character)) return false;
        try { return StrictUtf8.GetByteCount(value) is >= MinimumNewBytes and <= MaximumBytes; }
        catch (EncoderFallbackException) { return false; }
    }
}
