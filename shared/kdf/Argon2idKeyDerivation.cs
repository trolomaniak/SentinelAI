using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace SentinelAI.Cryptography;

/// <summary>RFC 9106 memory-constrained profile with bounded concurrent memory use.</summary>
public static class Argon2idKeyDerivation
{
    public const int MemoryKiB = 65_536;
    public const int Iterations = 3;
    public const int Parallelism = 4;
    public const int TagBytes = 32;

    private static readonly UTF8Encoding PasswordEncoding = new(false, true);
    // Login and recovery share this process-wide limit. Each derivation allocates 64 MiB
    // of working blocks plus library overhead. Lanes run serially inside each derivation.
    private static readonly SemaphoreSlim DerivationSlots = new(2, 2);

    public static void Derive(ReadOnlySpan<char> password, ReadOnlySpan<byte> salt, Span<byte> destination)
    {
        if (salt.Length is not (16 or 32)) throw new ArgumentException("Expected a 16- or 32-byte salt.", nameof(salt));
        if (destination.Length != TagBytes) throw new ArgumentException("Expected a 32-byte destination.", nameof(destination));

        DerivationSlots.Wait();
        byte[]? passwordBytes = null;
        byte[]? tag = null;
        try
        {
            passwordBytes = new byte[PasswordEncoding.GetByteCount(password)];
            PasswordEncoding.GetBytes(password, passwordBytes);
            tag = new byte[TagBytes];

            var parameters = new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
                .WithVersion(Argon2Parameters.Version13)
                .WithMemoryAsKB(MemoryKiB)
                .WithIterations(Iterations)
                .WithParallelism(Parallelism)
                .WithSalt(salt.ToArray())
                .Build();
            var generator = new Argon2BytesGenerator();
            generator.Init(parameters);
            generator.GenerateBytes(passwordBytes, tag);
            tag.CopyTo(destination);
        }
        finally
        {
            if (passwordBytes is not null) CryptographicOperations.ZeroMemory(passwordBytes);
            if (tag is not null) CryptographicOperations.ZeroMemory(tag);
            DerivationSlots.Release();
        }
    }
}
