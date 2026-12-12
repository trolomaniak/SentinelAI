using System.Buffers;
using System.Buffers.Binary;
using System.Buffers.Text;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using SentinelAI.Contracts.OperatorAccess;

namespace SentinelAI.Core.OperatorAccess;

internal sealed record OperatorRecoveryCode(string Code, byte[] Hash)
{
    public override string ToString() => nameof(OperatorRecoveryCode);
}

internal static class OperatorMfa
{
    public const int SecretLength = 32;
    public const int LegacySecretLength = 20;
    public const int RecoveryCodeCount = 10;

    private const int RecoverySecretLength = 16;
    private const int RecoveryDisplayLength = 35;
    private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static ReadOnlySpan<byte> RecoveryHashPurpose => "SentinelAI/Core/operator-recovery-code/v1\0"u8;

    public static byte[] GenerateSecret() => RandomNumberGenerator.GetBytes(SecretLength);

    public static string EncodeSecret(ReadOnlySpan<byte> secret)
    {
        if (secret.Length != SecretLength)
        {
            throw new ArgumentException("The enrollment TOTP secret must contain 32 bytes.", nameof(secret));
        }

        Span<char> encoded = stackalloc char[OperatorTotpContract.EncodedSecretLength];
        var buffer = 0;
        var bits = 0;
        var index = 0;
        foreach (var value in secret)
        {
            buffer = (buffer << 8) | value;
            bits += 8;
            while (bits >= 5)
            {
                bits -= 5;
                encoded[index++] = Base32Alphabet[(buffer >> bits) & 31];
            }
        }
        if (bits > 0) encoded[index] = Base32Alphabet[(buffer << (5 - bits)) & 31];

        var result = new string(encoded);
        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(encoded));
        return result;
    }

    public static bool TryVerifyTotp(ReadOnlySpan<byte> secret, string? code, DateTimeOffset utcNow, out long counter)
    {
        counter = -1;
        var seconds = utcNow.ToUnixTimeSeconds();
        // The size of the DPAPI-authenticated secret distinguishes the existing format from the enrollment format.
        var legacy = secret.Length == LegacySecretLength;
        var digits = legacy ? OperatorTotpContract.LegacyDigits : OperatorTotpContract.Digits;
        if ((!legacy && secret.Length != SecretLength) || code is null || code.Length != digits || seconds < 0 ||
            code.AsSpan().IndexOfAnyExceptInRange('0', '9') >= 0)
        {
            return false;
        }

        Span<byte> supplied = stackalloc byte[digits];
        for (var index = 0; index < supplied.Length; index++)
        {
            supplied[index] = (byte)code[index];
        }

        Span<byte> movingFactor = stackalloc byte[sizeof(long)];
        Span<byte> mac = stackalloc byte[legacy ? HMACSHA1.HashSizeInBytes : HMACSHA256.HashSizeInBytes];
        Span<byte> candidate = stackalloc byte[digits];
        var modulus = legacy ? 1_000_000u : 100_000_000u;
        try
        {
            var current = seconds / OperatorTotpContract.PeriodSeconds;
            for (var step = Math.Max(0, current - 1); step <= current + 1; step++)
            {
                BinaryPrimitives.WriteInt64BigEndian(movingFactor, step);
                if (legacy) HMACSHA1.HashData(secret, movingFactor, mac);
                else HMACSHA256.HashData(secret, movingFactor, mac);
                var offset = mac[^1] & 15;
                var number = (BinaryPrimitives.ReadUInt32BigEndian(mac[offset..]) & 0x7fff_ffff) % modulus;
                _ = Utf8Formatter.TryFormat(number, candidate, out _, new StandardFormat('D', (byte)digits));
                if (CryptographicOperations.FixedTimeEquals(candidate, supplied))
                {
                    // If adjacent counters collide, use the newer one. The store consumes a counter atomically.
                    counter = step;
                }
            }

            return counter >= 0;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(supplied);
            CryptographicOperations.ZeroMemory(mac);
            CryptographicOperations.ZeroMemory(candidate);
        }
    }

    public static OperatorRecoveryCode[] GenerateRecoveryCodes()
    {
        var codes = new OperatorRecoveryCode[RecoveryCodeCount];
        var distinct = new HashSet<string>(StringComparer.Ordinal);
        Span<byte> random = stackalloc byte[RecoverySecretLength];
        Span<char> formatted = stackalloc char[RecoveryDisplayLength];
        try
        {
            for (var index = 0; index < codes.Length;)
            {
                RandomNumberGenerator.Fill(random);
                for (var group = 0; group < 4; group++)
                {
                    var position = group * 9;
                    _ = Convert.TryToHexString(random.Slice(group * 4, 4), formatted.Slice(position, 8), out _);
                    if (group < 3)
                    {
                        formatted[position + 8] = '-';
                    }
                }

                var code = new string(formatted);
                if (distinct.Add(code))
                {
                    codes[index++] = new OperatorRecoveryCode(code, HashRecoverySecret(random));
                }
            }

            return codes;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(random);
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(formatted));
        }
    }

    public static bool TryHashRecoveryCode(string? code, [NotNullWhen(true)] out byte[]? hash)
    {
        hash = null;
        if (code is null || code.Length is not (RecoveryDisplayLength or RecoverySecretLength * 2))
        {
            return false;
        }

        Span<byte> random = stackalloc byte[RecoverySecretLength];
        try
        {
            var grouped = code.Length == RecoveryDisplayLength;
            var position = 0;
            for (var index = 0; index < random.Length; index++)
            {
                if (grouped && index > 0 && index % 4 == 0 && code[position++] != '-')
                {
                    return false;
                }

                var high = HexValue(code[position++]);
                var low = HexValue(code[position++]);
                if (high < 0 || low < 0)
                {
                    return false;
                }

                random[index] = (byte)((high << 4) | low);
            }

            hash = HashRecoverySecret(random);
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(random);
        }
    }

    public static bool VerifyRecoveryCodeHash(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> actual) =>
        expected.Length == SHA256.HashSizeInBytes && actual.Length == SHA256.HashSizeInBytes &&
        CryptographicOperations.FixedTimeEquals(expected, actual);

    private static byte[] HashRecoverySecret(ReadOnlySpan<byte> secret)
    {
        Span<byte> input = stackalloc byte[RecoveryHashPurpose.Length + RecoverySecretLength];
        RecoveryHashPurpose.CopyTo(input);
        secret.CopyTo(input[RecoveryHashPurpose.Length..]);
        try
        {
            return SHA256.HashData(input);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
        }
    }

    private static int HexValue(char character) => character switch
    {
        >= '0' and <= '9' => character - '0',
        >= 'A' and <= 'F' => character - 'A' + 10,
        >= 'a' and <= 'f' => character - 'a' + 10,
        _ => -1
    };
}
