using System.Formats.Asn1;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace SentinelAI.Cryptography;

/// <summary>FIPS 204 pure ML-DSA-65 with RFC 9881 DER key containers.</summary>
public static class MlDsa65Signature
{
    public const int SignatureBytes = 3309;
    public const int MaximumPublicKeyPemChars = 4096;
    public const int MaximumPrivateKeyPemChars = 4096;
    private const int PublicKeyBytes = 1952;
    private const int SeedBytes = 32;
    private const string AlgorithmOid = "2.16.840.1.101.3.4.3.18";
    private const string PublicLabel = "PUBLIC KEY";
    private const string PrivateLabel = "PRIVATE KEY";
    private static readonly Asn1Tag PrivateSeedTag = new(TagClass.ContextSpecific, 0);

    public sealed record KeyPair(string PublicKeyPem, string PrivateKeyPem)
    {
        public override string ToString() => nameof(KeyPair);
    }

    public static KeyPair GenerateKeyPair()
    {
        using var key = GeneratePrivateKey();
        return new(key.PublicKeyPem, key.ExportPrivatePem());
    }

    public static PrivateKey GeneratePrivateKey() => new(RandomNumberGenerator.GetBytes(SeedBytes));

    public static PublicKey ReadPublicKeyPem(string pem)
    {
        try
        {
            var der = ReadPem(pem, PublicLabel, MaximumPublicKeyPemChars);
            var reader = new AsnReader(der, AsnEncodingRules.DER);
            var spki = reader.ReadSequence();
            ReadAlgorithm(spki);
            var bytes = spki.ReadBitString(out var unusedBits);
            spki.ThrowIfNotEmpty();
            reader.ThrowIfNotEmpty();
            if (unusedBits != 0 || bytes.Length != PublicKeyBytes) throw new ArgumentException();
            return new(der, MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_65, bytes));
        }
        catch (Exception exception) when (exception is AsnContentException or ArgumentException or FormatException)
        {
            throw new ArgumentException("One public ML-DSA-65 SPKI PEM key is required.", nameof(pem), exception);
        }
    }

    public static PrivateKey ReadPrivateKeyPem(string pem)
    {
        byte[]? der = null, seed = null;
        try
        {
            der = ReadPem(pem, PrivateLabel, MaximumPrivateKeyPemChars);
            var reader = new AsnReader(der, AsnEncodingRules.DER);
            var info = reader.ReadSequence();
            if (!info.TryReadInt32(out var version) || version != 0) throw new ArgumentException();
            ReadAlgorithm(info);
            if (!info.TryReadPrimitiveOctetString(out var rawKey)) throw new ArgumentException();
            var key = new AsnReader(rawKey, AsnEncodingRules.DER);
            seed = key.ReadOctetString(PrivateSeedTag);
            key.ThrowIfNotEmpty();
            info.ThrowIfNotEmpty();
            reader.ThrowIfNotEmpty();
            if (seed.Length != SeedBytes) throw new ArgumentException();
            var result = new PrivateKey(seed);
            seed = null;
            return result;
        }
        catch (Exception exception) when (exception is AsnContentException or ArgumentException or FormatException)
        {
            throw new ArgumentException("One seed-form ML-DSA-65 PKCS#8 PEM key is required.", nameof(pem), exception);
        }
        finally
        {
            if (seed is not null) CryptographicOperations.ZeroMemory(seed);
            if (der is not null) CryptographicOperations.ZeroMemory(der);
        }
    }

    private static byte[] ReadPem(string pem, string label, int limit)
    {
        if (pem is not { Length: > 0 } || pem.Length > limit ||
            !PemEncoding.TryFind(pem, out var fields) || pem[fields.Label] != label)
            throw new ArgumentException();
        var (offset, length) = fields.Location.GetOffsetAndLength(pem.Length);
        if (!pem.AsSpan(0, offset).IsWhiteSpace() || !pem.AsSpan(offset + length).IsWhiteSpace())
            throw new ArgumentException();
        return Convert.FromBase64String(pem[fields.Base64Data]);
    }

    private static void ReadAlgorithm(AsnReader parent)
    {
        var algorithm = parent.ReadSequence();
        if (algorithm.ReadObjectIdentifier() != AlgorithmOid) throw new ArgumentException();
        algorithm.ThrowIfNotEmpty();
    }

    private static void WriteAlgorithm(AsnWriter parent)
    {
        using (parent.PushSequence()) parent.WriteObjectIdentifier(AlgorithmOid);
    }

    public sealed class PublicKey
    {
        private readonly byte[] _der;
        private readonly MLDsaPublicKeyParameters _key;

        internal PublicKey(byte[] der, MLDsaPublicKeyParameters key)
        {
            _der = der;
            _key = key;
        }

        public byte[] ExportSubjectPublicKeyInfo() => _der.ToArray();

        public bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
        {
            if (signature.Length != SignatureBytes) return false;
            var verifier = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: false);
            verifier.Init(false, _key);
            verifier.BlockUpdate(message);
            return verifier.VerifySignature(signature.ToArray());
        }
    }

    public sealed class PrivateKey : IDisposable
    {
        private readonly byte[] _seed;
        private bool _disposed;

        internal PrivateKey(byte[] seed) => _seed = seed;

        public string PublicKeyPem
        {
            get
            {
                var writer = new AsnWriter(AsnEncodingRules.DER);
                using (writer.PushSequence())
                {
                    WriteAlgorithm(writer);
                    writer.WriteBitString(Expand().GetPublicKeyEncoded());
                }
                return PemEncoding.WriteString(PublicLabel, writer.Encode());
            }
        }

        public byte[] Sign(ReadOnlySpan<byte> message)
        {
            var signer = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: false);
            signer.Init(true, Expand());
            signer.BlockUpdate(message);
            return signer.GenerateSignature();
        }

        internal string ExportPrivatePem()
        {
            var inner = new AsnWriter(AsnEncodingRules.DER);
            var writer = new AsnWriter(AsnEncodingRules.DER);
            lock (_seed)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                inner.WriteOctetString(_seed, PrivateSeedTag);
            }
            byte[]? wrappedSeed = null, der = null;
            try
            {
                using (writer.PushSequence())
                {
                    writer.WriteInteger(0);
                    WriteAlgorithm(writer);
                    wrappedSeed = inner.Encode();
                    writer.WriteOctetString(wrappedSeed);
                }
                der = writer.Encode();
                return PemEncoding.WriteString(PrivateLabel, der);
            }
            finally
            {
                inner.Reset();
                writer.Reset();
                if (wrappedSeed is not null) CryptographicOperations.ZeroMemory(wrappedSeed);
                if (der is not null) CryptographicOperations.ZeroMemory(der);
            }
        }

        private MLDsaPrivateKeyParameters Expand()
        {
            lock (_seed)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                return MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, _seed);
            }
        }

        public void Dispose()
        {
            lock (_seed)
            {
                CryptographicOperations.ZeroMemory(_seed);
                _disposed = true;
            }
        }
    }
}
