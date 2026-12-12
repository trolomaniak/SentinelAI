using System.Security.Cryptography;
using SentinelAI.Core.Backups;

namespace SentinelAI.Core.OperatorAccess;

internal interface IOperatorMfaSecretProtection
{
    bool IsSupported { get; }
    byte[] Protect(ReadOnlySpan<byte> value);
    byte[] Unprotect(ReadOnlySpan<byte> value);
}

internal sealed class WindowsOperatorMfaSecretProtection : IOperatorMfaSecretProtection
{
    private const string Purpose = "SentinelAI/Core/operator-totp-secret/v1";
    private const string Failure = "Operator MFA secret protection failed.";

    public bool IsSupported => OperatingSystem.IsWindows();

    public byte[] Protect(ReadOnlySpan<byte> value)
    {
        if (value.Length != OperatorMfa.SecretLength)
        {
            throw new CryptographicException(Failure);
        }

        return MachineDpapiSecretProtection.Transform(value, Purpose, Failure, protect: true);
    }

    public byte[] Unprotect(ReadOnlySpan<byte> value)
    {
        var secret = MachineDpapiSecretProtection.Transform(value, Purpose, Failure, protect: false);
        if (secret.Length is OperatorMfa.SecretLength or OperatorMfa.LegacySecretLength)
        {
            return secret;
        }

        CryptographicOperations.ZeroMemory(secret);
        throw new CryptographicException(Failure);
    }
}
