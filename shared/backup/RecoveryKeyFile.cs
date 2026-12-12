using System.Buffers.Binary;
using System.Security.Cryptography;
using SentinelAI.Cryptography;

namespace SentinelAI.Backup;

/// <summary>A portable recovery secret encrypted with an owner-supplied passphrase; no filesystem or logging.</summary>
public static class RecoveryKeyFile
{
    public const int MinimumNewPassphraseLength = 15;
    public const int MaximumPassphraseLength = 1024;
    private const int LegacyIterations = 600_000;
    private const int MinimumLegacyPassphraseLength = 12;
    private const int SaltBytes = 32;
    private const int NonceBytes = 12;
    private const int KeyBytes = 32;
    private const int TagBytes = 16;
    private const int SaltOffset = 8;
    private const int LegacySaltOffset = 12;
    private const int HeaderBytes = SaltOffset + SaltBytes + NonceBytes;
    private const int CurrentFileBytes = HeaderBytes + KeyBytes + TagBytes;
    public const int MaximumFileBytes = LegacySaltOffset + SaltBytes + NonceBytes + KeyBytes + TagBytes;

    private static ReadOnlySpan<byte> Magic => "SAIRKY02"u8;
    private static ReadOnlySpan<byte> LegacyMagic => "SAIRKY01"u8;

    public static byte[] Create(ReadOnlySpan<byte> key, ReadOnlySpan<char> passphrase)
    {
        if (key.Length != KeyBytes) throw new ArgumentException("A 32-byte recovery key is required.");
        Validate(passphrase, MinimumNewPassphraseLength);
        if (passphrase.IsWhiteSpace()) throw new ArgumentException("The recovery passphrase is invalid.");
        var file = new byte[CurrentFileBytes];
        Magic.CopyTo(file);
        var salt = file.AsSpan(SaltOffset, SaltBytes);
        var nonce = file.AsSpan(SaltOffset + SaltBytes, NonceBytes);
        RandomNumberGenerator.Fill(salt);
        RandomNumberGenerator.Fill(nonce);
        Span<byte> wrapping = stackalloc byte[KeyBytes];
        try
        {
            Argon2idKeyDerivation.Derive(passphrase, salt, wrapping);
            using var aes = new AesGcm(wrapping, TagBytes);
            aes.Encrypt(nonce, key, file.AsSpan(HeaderBytes, KeyBytes),
                file.AsSpan(HeaderBytes + KeyBytes, TagBytes), file.AsSpan(0, HeaderBytes));
            return file;
        }
        finally { CryptographicOperations.ZeroMemory(wrapping); }
    }

    public static byte[] Open(ReadOnlySpan<byte> file, ReadOnlySpan<char> passphrase)
    {
        // The format version fixes the KDF and its cost before any work on the passphrase.
        var legacy = file.Length == MaximumFileBytes && file[..8].SequenceEqual(LegacyMagic) &&
            BinaryPrimitives.ReadInt32BigEndian(file.Slice(8, 4)) == LegacyIterations;
        if (!legacy && (file.Length != CurrentFileBytes || !file[..8].SequenceEqual(Magic)))
            throw Invalid();
        Validate(passphrase, legacy ? MinimumLegacyPassphraseLength : MinimumNewPassphraseLength);
        var saltOffset = legacy ? LegacySaltOffset : SaltOffset;
        var salt = file.Slice(saltOffset, SaltBytes);
        var nonce = file.Slice(saltOffset + SaltBytes, NonceBytes);
        var headerBytes = saltOffset + SaltBytes + NonceBytes;
        Span<byte> wrapping = stackalloc byte[KeyBytes];
        var key = new byte[KeyBytes];
        try
        {
            if (legacy)
                Rfc2898DeriveBytes.Pbkdf2(passphrase, salt, wrapping, LegacyIterations, HashAlgorithmName.SHA256);
            else
                Argon2idKeyDerivation.Derive(passphrase, salt, wrapping);
            using var aes = new AesGcm(wrapping, TagBytes);
            aes.Decrypt(nonce, file.Slice(headerBytes, KeyBytes), file.Slice(headerBytes + KeyBytes, TagBytes),
                key, file[..headerBytes]);
            return key;
        }
        catch (CryptographicException)
        {
            CryptographicOperations.ZeroMemory(key);
            throw Invalid();
        }
        finally { CryptographicOperations.ZeroMemory(wrapping); }
    }

    private static void Validate(ReadOnlySpan<char> passphrase, int minimumLength)
    {
        if (passphrase.Length < minimumLength || passphrase.Length > MaximumPassphraseLength)
            throw new ArgumentException($"The recovery passphrase must have {minimumLength} to {MaximumPassphraseLength} characters.");
        // Reject ill-formed UTF-16 rather than permitting two distinct inputs to derive the same replacement text.
        for (var i = 0; i < passphrase.Length; i++)
        {
            if (char.IsHighSurrogate(passphrase[i]))
            {
                if (i + 1 >= passphrase.Length || !char.IsLowSurrogate(passphrase[++i])) throw new ArgumentException("The recovery passphrase is invalid.");
            }
            else if (char.IsLowSurrogate(passphrase[i])) throw new ArgumentException("The recovery passphrase is invalid.");
        }
    }

    private static InvalidDataException Invalid() => new("The recovery key file or passphrase is invalid.");
}
