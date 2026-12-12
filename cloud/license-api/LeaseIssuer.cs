using System.Security.Cryptography;
using System.Text;
using SentinelAI.Contracts.Licensing;
using SentinelAI.Cryptography;
using SentinelAI.Licensing;

namespace SentinelAI.LicenseApi;

// This class belongs only to the cloud issuer. Core and the verifier library never load private keys.
public sealed class LeaseIssuer : IDisposable
{
    private readonly MlDsa65Signature.PrivateKey signingKey;
    private readonly object signingLock = new();
    private readonly string keyId;

    public LeaseIssuer(LicenseApiOptions options)
    {
        keyId = options.KeyId;
        try
        {
            var info = new FileInfo(options.SigningPrivateKeyPath);
            if (!info.Exists || info.Length is < 1 or > 16384)
            {
                throw new CryptographicException();
            }
            signingKey = MlDsa65Signature.ReadPrivateKeyPem(File.ReadAllText(options.SigningPrivateKeyPath));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException
            or ArgumentException or CryptographicException)
        {
            throw new InvalidOperationException("License API requires a readable server-side PKCS#8 ML-DSA-65 private key.");
        }
    }

    public SignedLease Issue(LicenseEntitlement grant, DateTimeOffset issuedAt)
    {
        var claims = new LeaseClaims(grant.OrganizationId, grant.InstallationId, grant.Plan,
            grant.EndpointLimit, grant.EnabledFeatures, issuedAt.ToUniversalTime(), issuedAt.ToUniversalTime().AddDays(7));
        var signingInput = LeaseTokenFormat.CreateSigningInput(claims, keyId);
        byte[] signature;
        lock (signingLock)
        {
            signature = signingKey.Sign(Encoding.ASCII.GetBytes(signingInput));
        }
        return new SignedLease(LeaseTokenFormat.Assemble(signingInput, signature));
    }

    public void Dispose()
    {
        lock (signingLock)
        {
            signingKey.Dispose();
        }
    }
}
