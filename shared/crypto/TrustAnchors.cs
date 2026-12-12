using System.Text;
using SentinelAI.Cryptography;

namespace SentinelAI.Licensing;

/// <summary>An immutable snapshot of named ML-DSA-65 public keys.</summary>
internal static class TrustAnchors
{
    public static Dictionary<string, MlDsa65Signature.PublicKey> Load(IReadOnlyDictionary<string, string> publicKeyPems)
    {
        ArgumentNullException.ThrowIfNull(publicKeyPems);
        if (publicKeyPems.Count > 32) throw new ArgumentException("At most 32 overlapping verification keys are supported.", nameof(publicKeyPems));
        var keys = new Dictionary<string, MlDsa65Signature.PublicKey>(StringComparer.Ordinal);
        foreach (var (keyId, pem) in publicKeyPems)
        {
            if (!LeaseTokenFormat.IsIdentifier(keyId) || string.IsNullOrWhiteSpace(pem))
                throw new ArgumentException("Each verification key must be a bounded identifier and a public SPKI PEM.", nameof(publicKeyPems));
            try { keys.Add(keyId, MlDsa65Signature.ReadPublicKeyPem(pem)); }
            catch (ArgumentException)
            {
                throw new ArgumentException("Verification key must be a valid ML-DSA-65 public SPKI PEM.", nameof(publicKeyPems));
            }
        }
        return keys;
    }

    public static bool VerifySignature(MlDsa65Signature.PublicKey publicKey, string signingInput, byte[] signature) =>
        publicKey.Verify(Encoding.ASCII.GetBytes(signingInput), signature);
}
