using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Identity;
using SentinelAI.Core.Persistence;
using SentinelAI.Cryptography;

namespace SentinelAI.Core.OperatorAccess;

internal sealed class OperatorPasswordHasher : IPasswordHasher<AdminRecord>
{
    private const int SaltBytes = 16;
    private const int EncodedSaltLength = 22;
    private const int EncodedTagLength = 43;
    private const int MaximumLegacyIterations = 600_000;
    private const string Prefix = "$argon2id$v=19$m=65536,t=3,p=4$";
    private static readonly PasswordHasher<AdminRecord> Legacy = new();
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public string HashPassword(AdminRecord user, string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        Span<byte> salt = stackalloc byte[SaltBytes];
        Span<byte> tag = stackalloc byte[Argon2idKeyDerivation.TagBytes];
        RandomNumberGenerator.Fill(salt);
        try
        {
            Argon2idKeyDerivation.Derive(password, salt, tag);
            return Format(salt, tag);
        }
        finally { CryptographicOperations.ZeroMemory(tag); }
    }

    public PasswordVerificationResult VerifyHashedPassword(AdminRecord user, string hashedPassword, string providedPassword)
    {
        ArgumentNullException.ThrowIfNull(hashedPassword);
        ArgumentNullException.ThrowIfNull(providedPassword);
        if (!hashedPassword.StartsWith('$'))
            return VerifyLegacy(user, hashedPassword, providedPassword);

        if (hashedPassword.Length != Prefix.Length + EncodedSaltLength + 1 + EncodedTagLength ||
            !hashedPassword.StartsWith(Prefix, StringComparison.Ordinal) ||
            hashedPassword[Prefix.Length + EncodedSaltLength] != '$')
            return PasswordVerificationResult.Failed;

        Span<byte> salt = stackalloc byte[SaltBytes];
        Span<byte> expected = stackalloc byte[Argon2idKeyDerivation.TagBytes];
        Span<byte> actual = stackalloc byte[Argon2idKeyDerivation.TagBytes];
        try
        {
            if (!TryReadUnpaddedBase64(hashedPassword.AsSpan(Prefix.Length, EncodedSaltLength), salt) ||
                !TryReadUnpaddedBase64(hashedPassword.AsSpan(Prefix.Length + EncodedSaltLength + 1), expected))
                return PasswordVerificationResult.Failed;

            Argon2idKeyDerivation.Derive(providedPassword, salt, actual);
            return CryptographicOperations.FixedTimeEquals(actual, expected)
                ? PasswordVerificationResult.Success : PasswordVerificationResult.Failed;
        }
        catch (EncoderFallbackException) { return PasswordVerificationResult.Failed; }
        finally
        {
            CryptographicOperations.ZeroMemory(actual);
            CryptographicOperations.ZeroMemory(expected);
        }
    }

    // A decoy always incurs the normal verification cost without deriving a password at startup.
    internal static string CreateDecoyHash() =>
        Format(RandomNumberGenerator.GetBytes(SaltBytes), RandomNumberGenerator.GetBytes(Argon2idKeyDerivation.TagBytes));

    private static string Format(ReadOnlySpan<byte> salt, ReadOnlySpan<byte> tag) =>
        $"{Prefix}{Convert.ToBase64String(salt).TrimEnd('=')}${Convert.ToBase64String(tag).TrimEnd('=')}";

    private static bool TryReadUnpaddedBase64(ReadOnlySpan<char> field, Span<byte> destination)
    {
        Span<char> buffer = stackalloc char[44];
        var padded = buffer[..((field.Length + 3) / 4 * 4)];
        field.CopyTo(padded);
        padded[field.Length..].Fill('=');
        return Convert.TryFromBase64Chars(padded, destination, out var length) && length == destination.Length &&
            Convert.TryToBase64Chars(destination, buffer, out _) && field.SequenceEqual(buffer[..field.Length]);
    }

    private static PasswordVerificationResult VerifyLegacy(AdminRecord user, string hash, string password)
    {
        // Legacy Identity data carries its own PBKDF2 cost. Bound it before calling the external verifier.
        Span<byte> decoded = stackalloc byte[96];
        if (!Convert.TryFromBase64String(hash, decoded, out var length) || length < 13 || decoded[0] != 1 ||
            BinaryPrimitives.ReadUInt32BigEndian(decoded[5..9]) is 0 or > MaximumLegacyIterations)
            return PasswordVerificationResult.Failed;
        try
        {
            _ = StrictUtf8.GetByteCount(password);
            return Legacy.VerifyHashedPassword(user, hash, password) != PasswordVerificationResult.Failed
                ? PasswordVerificationResult.SuccessRehashNeeded : PasswordVerificationResult.Failed;
        }
        catch (EncoderFallbackException) { return PasswordVerificationResult.Failed; }
    }
}
