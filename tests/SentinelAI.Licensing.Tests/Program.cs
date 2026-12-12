using System.Security.Cryptography;
using System.Text;
using SentinelAI.Contracts.Licensing;
using SentinelAI.Cryptography;
using SentinelAI.Licensing;

var assertions = 0;
var now = new DateTimeOffset(2026, 10, 2, 12, 0, 0, TimeSpan.Zero);
var organizationId = Guid.Parse("11111111-1111-1111-1111-111111111111");
var installationId = Guid.Parse("22222222-2222-2222-2222-222222222222");
var claims = new LeaseClaims(organizationId, installationId, "BUSINESS", 25, ["cloud_ai", "pdf_reports", "api"], now, now.AddDays(7));
var firstPair = MlDsa65Signature.GenerateKeyPair();
var secondPair = MlDsa65Signature.GenerateKeyPair();
using var firstKey = MlDsa65Signature.ReadPrivateKeyPem(firstPair.PrivateKeyPem);
using var secondKey = MlDsa65Signature.ReadPrivateKeyPem(secondPair.PrivateKeyPem);
var publicKeys = new Dictionary<string, string> { ["dev-key-1"] = firstPair.PublicKeyPem };
var verifier = new LeaseTokenVerifier(publicKeys);
var signingInput = LeaseTokenFormat.CreateSigningInput(claims, "dev-key-1");
var validToken = LeaseTokenFormat.Assemble(signingInput, firstKey.Sign(Encoding.ASCII.GetBytes(signingInput)));
var valid = Verify(validToken);
Ensure(valid.Status == LeaseVerificationStatus.Valid && valid.KeyId == "dev-key-1" &&
       valid.Claims is { Plan: "BUSINESS", EndpointLimit: 25 } && valid.Claims.EnabledFeatures.SequenceEqual(claims.EnabledFeatures) &&
       valid.Claims.OrganizationId == organizationId && valid.Claims.InstallationId == installationId &&
       valid.Claims.IssuedAt == now && valid.Claims.FullModeUntil == now.AddDays(7),
    "Generated development keys verify all lease claims locally.");
Ensure(validToken.Length < LeaseTokenFormat.MaxTokenLength && validToken.Split('.').Length == 3 &&
       validToken.All(character => char.IsAsciiLetterOrDigit(character) || character is '-' or '_' or '.'),
    "Wire token is compact, bounded unpadded base64url.");
Ensure(Verify(validToken, at: now.AddDays(7).AddTicks(-1)).Status == LeaseVerificationStatus.Valid,
    "The lease is valid immediately before its full-mode expiration.");
var expired = Verify(validToken, at: now.AddDays(7));
Ensure(expired.Status == LeaseVerificationStatus.Expired && expired.Claims is not null && expired.KeyId == "dev-key-1",
    "The exact expiration boundary is expired but authenticated claims remain available.");
Ensure(Verify(validToken, at: now.AddDays(10)).Status == LeaseVerificationStatus.Expired,
    "Offline verification detects a past expiration without calling an external service.");
var future = Verify(validToken, at: now.AddTicks(-1));
Ensure(future.Status == LeaseVerificationStatus.NotYetValid && future.Claims is null,
    "Future issuance is rejected with no usable claims and no clock-skew grace.");
Ensure(Verify(validToken, organization: Guid.NewGuid()) is { Status: LeaseVerificationStatus.IdentityMismatch, Claims: null } &&
       Verify(validToken, installation: Guid.NewGuid()) is { Status: LeaseVerificationStatus.IdentityMismatch, Claims: null },
    "Trusted claims cannot be replayed into another organization or installation.");
Ensure(Verify(validToken, organization: Guid.Empty).Status == LeaseVerificationStatus.Invalid &&
       Verify(validToken, installation: Guid.Empty).Status == LeaseVerificationStatus.Invalid,
    "An absent expected identity cannot disable the identity binding.");
Ensure(Verify(validToken, at: now.ToOffset(TimeSpan.FromHours(2))).Status == LeaseVerificationStatus.Valid,
    "Evaluation time compares absolute instants even when the caller supplies a local offset.");

// Snapshot public configuration and support an explicit overlap period for rotation.
publicKeys["dev-key-1"] = secondPair.PublicKeyPem;
publicKeys.Clear();
Ensure(Verify(validToken).Status == LeaseVerificationStatus.Valid,
    "Later dictionary mutations cannot change the verifier's trusted-key snapshot.");
var overlap = new LeaseTokenVerifier(new Dictionary<string, string>
{
    ["dev-key-1"] = firstPair.PublicKeyPem,
    ["dev-key-2"] = secondPair.PublicKeyPem
});
var rotatedInput = LeaseTokenFormat.CreateSigningInput(claims, "dev-key-2");
var rotatedToken = LeaseTokenFormat.Assemble(rotatedInput, secondKey.Sign(Encoding.ASCII.GetBytes(rotatedInput)));
Ensure(overlap.Verify(validToken, organizationId, installationId, now).Status == LeaseVerificationStatus.Valid &&
       overlap.Verify(rotatedToken, organizationId, installationId, now).Status == LeaseVerificationStatus.Valid,
    "Two explicitly trusted public keys verify during a rotation overlap.");
Ensure(Verify(rotatedToken).Status == LeaseVerificationStatus.Invalid &&
       new LeaseTokenVerifier(new Dictionary<string, string>()).Verify(validToken, organizationId, installationId, now).Status == LeaseVerificationStatus.Invalid,
    "Unknown signing keys and an empty trust set fail closed.");
Ensure(new LeaseTokenVerifier(new Dictionary<string, string> { ["dev-key-1"] = secondPair.PublicKeyPem })
        .Verify(validToken, organizationId, installationId, now) is { Status: LeaseVerificationStatus.Invalid, Claims: null, KeyId: null },
    "A matching key identifier does not compensate for a different public key.");

var parts = validToken.Split('.');
var headerJson = Decode(parts[0]);
var payloadJson = Decode(parts[1]);
Ensure(Verify(parts[0] + "." + Encode(payloadJson.Replace("BUSINESS", "ENTERPRISE")) + "." + parts[2]) is
       { Status: LeaseVerificationStatus.Invalid, Claims: null }, "Modified entitlements fail signature verification.");
Ensure(Verify(Encode(headerJson.Replace("dev-key-1", "dev-key-2")) + "." + parts[1] + "." + parts[2]).Status == LeaseVerificationStatus.Invalid,
    "Modified protected key identifiers fail verification.");
var corruptSignature = Convert.FromBase64String(Pad(parts[2]));
corruptSignature[0] ^= 1;
Ensure(Verify(parts[0] + "." + parts[1] + "." + EncodeBytes(corruptSignature)).Status == LeaseVerificationStatus.Invalid,
    "A changed signature is invalid.");
using var legacyKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var legacyInput = Encode(headerJson.Replace("ML-DSA-65", "ES256").Replace("sentinelai-lease-v2", "sentinelai-lease-v1")) + "." + parts[1];
var legacySignature = legacyKey.SignData(Encoding.ASCII.GetBytes(legacyInput), HashAlgorithmName.SHA256,
    DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
Ensure(Verify(legacyInput + "." + EncodeBytes(legacySignature)).Status == LeaseVerificationStatus.Invalid,
    "A valid version-one ES256 lease cannot downgrade ML-DSA-65 verification.");

var malformedHeaders = new[]
{
    headerJson.Replace("ML-DSA-65", "none"),
    headerJson.Replace("ML-DSA-65", "HS256"),
    headerJson.Replace("ML-DSA-65", "ES256"),
    headerJson.Replace("ML-DSA-65", "ML-DSA-44"),
    headerJson.Replace("sentinelai-lease-v2", "JWT"),
    headerJson.Replace("sentinelai-lease-v2", "sentinelai-lease-v1"),
    headerJson.Replace("sentinelai-lease-v2", "sentinelai-pilot-v2"),
    headerJson.Replace("\"kid\":\"dev-key-1\"", "\"kid\":\"missing-key\""),
    headerJson.Replace("\"kid\":\"dev-key-1\"", "\"kid\":\"\\uD800\""),
    headerJson.Replace("\"kid\":", "\"\\uD800\":"),
    headerJson.Replace("\"alg\":\"ML-DSA-65\"", "\"alg\":\"ML-DSA-65\",\"alg\":\"ML-DSA-65\""),
    headerJson.Replace("\"alg\":\"ML-DSA-65\"", "\"alg\":\"ML-DSA-65\",\"\\u0061lg\":\"ML-DSA-65\""),
    headerJson[..^1] + ",\"jku\":\"https://example.invalid/key\"}",
    headerJson[..^1] + ",\"crit\":[\"custom\"]}",
    "{\"alg\":\"ML-DSA-65\",\"kid\":\"dev-key-1\"}",
    "{\"alg\":\"ML-DSA-65\",\"typ\":\"sentinelai-lease-v2\",\"kid\":null}",
    headerJson[..^1] + ",}",
    "[" + headerJson + "]"
};
foreach (var header in malformedHeaders)
    Ensure(Verify(SignRaw(header, payloadJson)).Status == LeaseVerificationStatus.Invalid,
        "Unsupported, unknown, duplicated, escaped-duplicate or malformed protected headers fail even when signed.");

var invalidPayloads = new[]
{
    payloadJson.Replace("\"endpoint_limit\":25", "\"endpoint_limit\":25,\"endpoint_limit\":25"),
    payloadJson[..^1] + ",\"unrecognized_entitlement\":true}",
    payloadJson.Replace("\"endpoint_limit\":25", "\"endpoint_limit\":0"),
    payloadJson.Replace("\"endpoint_limit\":25", "\"endpoint_limit\":1000001"),
    payloadJson.Replace("\"endpoint_limit\":25", "\"endpoint_limit\":25.0"),
    payloadJson.Replace("\"endpoint_limit\":25", "\"endpoint_limit\":\"25\""),
    payloadJson.Replace(organizationId.ToString(), Guid.Empty.ToString()),
    payloadJson.Replace(installationId.ToString(), "not-a-guid"),
    payloadJson.Replace("BUSINESS", "BUSINESS plan"),
    payloadJson.Replace("BUSINESS", "\\uD800"),
    payloadJson.Replace("\"cloud_ai\",\"pdf_reports\",\"api\"", "\"cloud_ai\",\"cloud_ai\""),
    payloadJson.Replace("\"cloud_ai\",\"pdf_reports\",\"api\"", "null"),
    payloadJson.Replace("2026-10-09", "2026-10-10"),
    payloadJson.Replace("2026-10-09", "2026-10-02"),
    payloadJson.Replace("2026-10-09", "2026-10-01"),
    payloadJson.Replace("+00:00", "+01:00"),
    payloadJson.Replace("+00:00", ""),
    payloadJson.Replace("\"issued_at\":", "\"ISSUED_AT\":"),
    payloadJson[..^1] + ",}",
    "null"
};
foreach (var payload in invalidPayloads)
    Ensure(Verify(SignRaw(headerJson, payload)) is { Status: LeaseVerificationStatus.Invalid, Claims: null },
        "Signed malformed or semantically invalid claims cannot create usable entitlements.");

var invalidTokens = new string?[]
{
    null, "", " ", new('a', LeaseTokenFormat.MaxTokenLength + 1), validToken + ".extra", "." + validToken,
    parts[0] + "." + parts[1], parts[0] + "." + parts[1] + ".", validToken + "=", validToken + "\n",
    parts[0] + "=." + parts[1] + "." + parts[2],
    parts[0] + "." + parts[1] + "=." + parts[2],
    parts[0] + "." + parts[1] + ".!", "é." + parts[1] + "." + parts[2],
    new string('a', 1_025) + "." + parts[1] + "." + parts[2]
};
foreach (var token in invalidTokens)
    Ensure(Verify(token) is { Status: LeaseVerificationStatus.Invalid, Claims: null, KeyId: null },
        "Malformed, unbounded, non-base64url and unpadded-format violations fail closed.");
// Choose a header length with discarded base64 bits, then sign the alternate encoding itself.
var alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
var paddedHeader = headerJson + new string(' ', (4 - Encoding.UTF8.GetByteCount(headerJson) % 3) % 3);
var canonicalHeader = Encode(paddedHeader);
var alternateHeader = canonicalHeader[..^1] + alphabet[alphabet.IndexOf(canonicalHeader[^1]) + 1];
var nonCanonicalInput = alternateHeader + "." + parts[1];
Ensure(Decode(alternateHeader) == paddedHeader &&
       Verify(nonCanonicalInput + "." + EncodeBytes(firstKey.Sign(Encoding.ASCII.GetBytes(nonCanonicalInput))))
           .Status == LeaseVerificationStatus.Invalid,
    "A correctly signed but noncanonical base64url header is rejected.");
var signatureBytes = Convert.FromBase64String(Pad(parts[2]));
Ensure(signatureBytes.Length == MlDsa65Signature.SignatureBytes &&
       Verify(signingInput + "." + EncodeBytes(signatureBytes[..^1])).Status == LeaseVerificationStatus.Invalid &&
       Verify(signingInput + "." + EncodeBytes([.. signatureBytes, 0])).Status == LeaseVerificationStatus.Invalid,
    "An ML-DSA-65 signature must have exactly 3309 bytes.");

Ensure(LeaseTokenFormat.ValidateClaims(claims with { EnabledFeatures = [] }) &&
       LeaseTokenFormat.ValidateClaims(claims with { EndpointLimit = LeaseTokenFormat.MaxEndpointLimit }),
    "A plan may enable no optional features and accepts the explicit upper endpoint boundary.");
Ensure(!LeaseTokenFormat.ValidateClaims(claims with { EnabledFeatures = Enumerable.Range(0, 65).Select(index => "feature" + index).ToArray() }) &&
       !LeaseTokenFormat.ValidateClaims(claims with { Plan = new string('a', 65) }) &&
       !LeaseTokenFormat.ValidateClaims(claims with { EnabledFeatures = ["non_ascii_é"] }),
    "Feature counts and identifiers are strictly bounded ASCII values.");
Throws<ArgumentException>(() => LeaseTokenFormat.CreateSigningInput(claims with { OrganizationId = Guid.Empty }, "dev-key-1"),
    "Signing input construction rejects invalid claims before the server signs.");
Throws<ArgumentException>(() => LeaseTokenFormat.CreateSigningInput(claims, "not a key"),
    "Key identifiers cannot include spaces or control characters.");
Throws<ArgumentException>(() => LeaseTokenFormat.Assemble(signingInput, new byte[MlDsa65Signature.SignatureBytes - 1]),
    "Assembly rejects a short signature.");
Throws<ArgumentException>(() => LeaseTokenFormat.Assemble(Encode(headerJson) + "." + Encode(invalidPayloads[0]), new byte[MlDsa65Signature.SignatureBytes]),
    "Assembly rejects duplicate claims, rather than normalizing them silently.");
Ensure(new SignedLease(validToken).ToString() == nameof(SignedLease) &&
       new VerifyLeaseRequest(validToken).ToString() == nameof(VerifyLeaseRequest),
    "Logging bearer-token DTOs through ToString does not disclose a signed lease.");
Ensure(valid.Claims!.EnabledFeatures is not string[], "Verified features are returned as a read-only collection.");
Throws<NotSupportedException>(() => ((IList<string>)valid.Claims!.EnabledFeatures)[0] = "unexpected",
    "A caller cannot modify verified feature claims in place.");

Throws<ArgumentException>(() => new LeaseTokenVerifier(new Dictionary<string, string> { ["dev-key-1"] = firstPair.PrivateKeyPem }),
    "PKCS8 private material is rejected by the public verification configuration.");
Throws<ArgumentException>(() => new LeaseTokenVerifier(new Dictionary<string, string> { ["dev-key-1"] = legacyKey.ExportECPrivateKeyPem() }),
    "EC private material is rejected by the public verification configuration.");
Throws<ArgumentException>(() => new LeaseTokenVerifier(new Dictionary<string, string> { ["dev-key-1"] = firstPair.PublicKeyPem + "\n" + firstPair.PrivateKeyPem }),
    "Appending private material to a public PEM is rejected.");
Throws<ArgumentException>(() => new LeaseTokenVerifier(new Dictionary<string, string> { ["dev-key-1"] = firstPair.PublicKeyPem + "\n" + secondPair.PublicKeyPem }),
    "Ambiguous multiple public PEM blocks are rejected.");
Throws<ArgumentException>(() => new LeaseTokenVerifier(new Dictionary<string, string> { ["dev-key-1"] = "not a PEM" }),
    "Malformed verification keys fail configuration validation.");
Throws<ArgumentException>(() => new LeaseTokenVerifier(new Dictionary<string, string> { ["dev-key-1"] = legacyKey.ExportSubjectPublicKeyInfoPem() }),
    "A legacy ES256 public key cannot be trusted for ML-DSA-65 verification.");
using var rsa = RSA.Create(2048);
Throws<ArgumentException>(() => new LeaseTokenVerifier(new Dictionary<string, string> { ["dev-key-1"] = rsa.ExportSubjectPublicKeyInfoPem() }),
    "RSA public keys cannot be trusted for ML-DSA-65 verification.");
Throws<ArgumentException>(() => new LeaseTokenVerifier(Enumerable.Range(0, 33).ToDictionary(index => "key" + index, _ => firstPair.PublicKeyPem)),
    "An unbounded verification key ring is rejected.");
Throws<ArgumentException>(() => new LeaseTokenVerifier(new Dictionary<string, string> { ["invalid id"] = firstPair.PublicKeyPem }),
    "Verification key identifiers use the same bounded contract as protected headers.");

Parallel.For(0, 32, _ =>
{
    if (Verify(validToken).Status != LeaseVerificationStatus.Valid) throw new InvalidOperationException("Concurrent verification failed.");
});
Ensure(true, "Parallel reads create independent public verification instances and remain valid.");
assertions += await PilotLicenseTests.RunAsync();
Console.WriteLine($"Licensing crypto tests passed ({assertions} assertions, generated development keys only).");

LeaseVerificationResult Verify(string? token, Guid? organization = null, Guid? installation = null, DateTimeOffset? at = null) =>
    verifier.Verify(token, organization ?? organizationId, installation ?? installationId, at ?? now);
string SignRaw(string header, string payload)
{
    var input = Encode(header) + "." + Encode(payload);
    // Raw test signing deliberately bypasses construction so parser tests cannot mirror the implementation.
    return input + "." + EncodeBytes(firstKey.Sign(Encoding.ASCII.GetBytes(input)));
}
static string Encode(string value) => EncodeBytes(Encoding.UTF8.GetBytes(value));
static string EncodeBytes(byte[] value) => Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');
static string Pad(string value) => value.Replace('-', '+').Replace('_', '/') + new string('=', (4 - value.Length % 4) % 4);
static string Decode(string value) => Encoding.UTF8.GetString(Convert.FromBase64String(Pad(value)));
void Ensure(bool condition, string message)
{
    assertions++;
    if (!condition) throw new InvalidOperationException(message);
}
void Throws<TException>(Action action, string message) where TException : Exception
{
    assertions++;
    try { action(); }
    catch (TException) { return; }
    throw new InvalidOperationException(message);
}
