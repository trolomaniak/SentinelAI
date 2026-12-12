using SentinelAI.Cryptography;

namespace SentinelAI.Updates;

/// <summary>Explicit operator trust for exactly one environment, release channel and artifact.</summary>
public sealed class UpdateVerificationPolicy
{
    public const string TrustFileFormat = "sentinelai-update-trust-v2";
    private readonly Dictionary<string, MlDsa65Signature.PublicKey> _publicKeys = new(StringComparer.Ordinal);
    internal Version ParsedInstalledVersion { get; }

    public UpdateVerificationPolicy(string requiredEnvironment, string channel, string artifactId, string installedVersion,
        IReadOnlyDictionary<string, string> trustedPublicKeyPems)
    {
        ArgumentNullException.ThrowIfNull(trustedPublicKeyPems);
        if (!UpdateManifestFormat.IsEnvironment(requiredEnvironment) || !UpdateManifestFormat.IsChannel(channel) ||
            !UpdateManifestFormat.IsIdentifier(artifactId) || !UpdateManifestFormat.TryVersion(installedVersion, out var parsedVersion) ||
            trustedPublicKeyPems.Count is < 1 or > 32)
            throw new ArgumentException("An explicit bounded update trust policy is required.");
        foreach (var (keyId, pem) in trustedPublicKeyPems)
        {
            if (!UpdateManifestFormat.IsIdentifier(keyId))
                throw new ArgumentException("Update trust requires a bounded identifier for each key.", nameof(trustedPublicKeyPems));
            _publicKeys.Add(keyId, MlDsa65Signature.ReadPublicKeyPem(pem));
        }
        RequiredEnvironment = requiredEnvironment;
        Channel = channel;
        ArtifactId = artifactId;
        InstalledVersion = installedVersion;
        ParsedInstalledVersion = parsedVersion;
    }

    public string RequiredEnvironment { get; }
    public string Channel { get; }
    public string ArtifactId { get; }
    public string InstalledVersion { get; }

    /// <summary>Validates an update trust root as exactly one ML-DSA-65 public SPKI PEM block.</summary>
    public static void ValidatePublicKeyPem(string pem) => _ = MlDsa65Signature.ReadPublicKeyPem(pem);

    internal bool TryGetPublicKey(string keyId, out MlDsa65Signature.PublicKey key) => _publicKeys.TryGetValue(keyId, out key!);
}
