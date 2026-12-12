using System.Security.Cryptography;
using SentinelAI.Core.Backups;
using SentinelAI.Core.OperatorAccess;

internal static class OperatorMfaTests
{
    private static readonly DateTimeOffset Start = new(2026, 12, 4, 12, 0, 0, TimeSpan.Zero);

    public static void Run()
    {
        VerifyTotp();
        VerifyRecoveryCodes();
        VerifyChallenges();
        VerifySessions();
        VerifySecretProtection();
        Console.WriteLine("Operator TOTP, recovery code, challenge, session and secret-protection checks passed.");
    }

    private static void VerifyTotp()
    {
        // RFC 6238 Appendix B, SHA-256 with eight decimal digits.
        var secret = "12345678901234567890123456789012"u8;
        Ensure(OperatorMfa.EncodeSecret(secret) == "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA",
            "The 32-byte seed did not use canonical unpadded Base32.");
        (long Seconds, string Code)[] vectors =
        [
            (59, "46119246"), (1_111_111_109, "68084774"), (1_111_111_111, "67062674"),
            (1_234_567_890, "91819424"), (2_000_000_000, "90698825"), (20_000_000_000, "77737706")
        ];
        foreach (var (seconds, code) in vectors)
        {
            Ensure(OperatorMfa.TryVerifyTotp(secret, code, DateTimeOffset.FromUnixTimeSeconds(seconds), out var step) &&
                   step == seconds / 30, "The RFC 6238 code or counter did not match.");
        }

        Ensure(OperatorMfa.TryVerifyTotp(secret, "46119246", DateTimeOffset.FromUnixTimeSeconds(29), out var next) && next == 1 &&
               OperatorMfa.TryVerifyTotp(secret, "46119246", DateTimeOffset.FromUnixTimeSeconds(60), out var previous) && previous == 1,
            "The TOTP window did not cover one adjacent counter.");
        foreach (var code in new[] { "46119246", " 6119246", "４６１１９２４６", "4611924", "461192460", "119246" })
        {
            Ensure(!OperatorMfa.TryVerifyTotp(secret, code, DateTimeOffset.FromUnixTimeSeconds(90), out var step) && step == -1,
                "The verifier accepted a code outside its time or ASCII-format window.");
        }
        var time = DateTimeOffset.FromUnixTimeSeconds(59);
        Ensure(!OperatorMfa.TryVerifyTotp([], "46119246", time, out _) &&
               !OperatorMfa.TryVerifyTotp(secret, "119246", time, out _),
            "The new TOTP seed accepted a six-digit downgrade or a missing secret.");

        var legacySecret = "12345678901234567890"u8;
        Ensure(OperatorMfa.TryVerifyTotp(legacySecret, "287082", time, out var legacyStep) && legacyStep == 1 &&
               !OperatorMfa.TryVerifyTotp(legacySecret, "94287082", time, out _),
            "A stored SHA-1 factor did not verify exclusively in its prior six-digit format.");
    }

    private static void VerifyRecoveryCodes()
    {
        var first = OperatorMfa.GenerateRecoveryCodes();
        var second = OperatorMfa.GenerateRecoveryCodes();
        Ensure(first.Length == OperatorMfa.RecoveryCodeCount && first.Select(code => code.Code).Distinct().Count() == first.Length &&
               !first.Select(code => code.Code).Intersect(second.Select(code => code.Code), StringComparer.Ordinal).Any(),
            "Recovery codes are not distinct.");
        foreach (var code in first)
        {
            Ensure(code.Code.Length == 35 && code.Code[8] == '-' && code.Code[17] == '-' && code.Code[26] == '-' &&
                   OperatorMfa.TryHashRecoveryCode(code.Code, out var canonical) &&
                   OperatorMfa.TryHashRecoveryCode(code.Code.Replace("-", "", StringComparison.Ordinal).ToLowerInvariant(), out var compact) &&
                   OperatorMfa.VerifyRecoveryCodeHash(code.Hash, canonical) && OperatorMfa.VerifyRecoveryCodeHash(code.Hash, compact),
                "The recovery code presentation and lookup forms did not hash to the same value.");
        }
        Ensure(!OperatorMfa.TryHashRecoveryCode("01234567_89abcdef-01234567-89abcdef", out _) &&
               !OperatorMfa.TryHashRecoveryCode("0123456789abcdef01234567x9abcdef", out _) &&
               !OperatorMfa.TryHashRecoveryCode(null, out _) &&
               !OperatorMfa.VerifyRecoveryCodeHash(first[0].Hash, []) &&
               !OperatorMfa.VerifyRecoveryCodeHash(first[0].Hash, first[1].Hash),
            "Recovery-code validation accepted invalid input or a different digest.");
        Ensure(!first[0].ToString().Contains(first[0].Code, StringComparison.Ordinal),
            "A recovery code is printable through its normal object representation.");
    }

    private static void VerifyChallenges()
    {
        var clock = new TestClock();
        using var tickets = new OperatorChallengeRegistry(clock);
        var account = Guid.NewGuid();
        var secret = OperatorMfa.GenerateSecret();
        var codes = OperatorMfa.GenerateRecoveryCodes();
        var hashes = codes.Select(code => code.Hash).ToArray();
        var ticket = tickets.TryCreate(account, 4, OperatorChallengeKind.Enrollment, secret, hashes)
            ?? throw new InvalidOperationException("The first MFA enrollment ticket was refused.");
        Ensure(ticket.ExpiresUtc == Start.AddMinutes(5) && ticket.Ticket != Guid.Empty, "The MFA ticket did not have a five-minute deadline.");
        using var lease = tickets.TryBeginAttempt(ticket.Ticket)
            ?? throw new InvalidOperationException("The MFA ticket did not permit a first attempt.");
        var leasedSecret = lease.PendingSecret;
        var leasedHashes = lease.PendingRecoveryHashes;
        Ensure(lease.AccountId == account && lease.SecurityVersion == 4 && lease.Kind == OperatorChallengeKind.Enrollment &&
               leasedSecret.Span.SequenceEqual(secret) &&
               leasedHashes.Select((hash, index) => OperatorMfa.VerifyRecoveryCodeHash(hash, hashes[index])).All(equal => equal),
            "The registry did not preserve the account, version or enrollment material.");
        Ensure(tickets.TryBeginAttempt(ticket.Ticket) is null && lease.TryConsume() && !lease.TryConsume() &&
               tickets.TryBeginAttempt(ticket.Ticket) is null, "A concurrent or previously used MFA ticket was admitted.");
        lease.Dispose();
        Ensure(leasedSecret.Span.IndexOfAnyExcept((byte)0) < 0 && leasedHashes.All(hash => hash.AsSpan().IndexOfAnyExcept((byte)0) < 0),
            "Disposing a challenge attempt did not clear its owned defensive copies.");

        var login = tickets.TryCreate(account, 4, OperatorChallengeKind.Login)
            ?? throw new InvalidOperationException("The MFA login ticket was refused.");
        for (var index = 0; index < OperatorChallengeRegistry.MaximumAttempts; index++)
        {
            using var invalid = tickets.TryBeginAttempt(login.Ticket);
            Ensure(invalid is { Kind: OperatorChallengeKind.Login, PendingSecret.IsEmpty: true, PendingRecoveryHashes.Count: 0 },
                "A login attempt was unavailable early or was given enrollment material.");
        }
        Ensure(tickets.TryBeginAttempt(login.Ticket) is null, "An exhausted MFA ticket was reusable.");

        var expired = tickets.TryCreate(account, 4, OperatorChallengeKind.Login)!;
        using var pending = tickets.TryBeginAttempt(expired.Ticket)!;
        clock.Advance(TimeSpan.FromMinutes(5));
        clock.StepWall(TimeSpan.FromDays(-5));
        Ensure(!pending.TryConsume() && tickets.TryBeginAttempt(expired.Ticket) is null,
            "The MFA challenge survived its monotonic deadline after the wall clock moved.");

        for (var index = 0; index < OperatorChallengeRegistry.MaximumTicketsPerAccount; index++)
        {
            Ensure(tickets.TryCreate(account, 4, OperatorChallengeKind.Login) is not null,
                "The account challenge limit was reached early.");
        }
        Ensure(tickets.TryCreate(account, 4, OperatorChallengeKind.Login) is null, "The account challenge limit was not enforced.");
        tickets.RevokeOperator(account);
        var subsequent = tickets.TryCreate(account, 5, OperatorChallengeKind.Login)!;
        using var invalidated = tickets.TryBeginAttempt(subsequent.Ticket)!;
        tickets.RevokeOperator(account);
        Ensure(!invalidated.TryConsume() && tickets.TryBeginAttempt(subsequent.Ticket) is null,
            "Revocation did not invalidate a pending or in-flight MFA ticket.");

        var old = tickets.TryCreate(account, 4, OperatorChallengeKind.Login)!;
        var current = tickets.TryCreate(account, 5, OperatorChallengeKind.Login)!;
        var unrelated = tickets.TryCreate(Guid.NewGuid(), 1, OperatorChallengeKind.Login)!;
        tickets.RevokeOlderOperatorVersions(account, 5);
        using (var verified = tickets.TryBeginAttempt(current.Ticket))
        using (var unrelatedAttempt = tickets.TryBeginAttempt(unrelated.Ticket))
        {
            Ensure(tickets.TryBeginAttempt(old.Ticket) is null && verified is not null && unrelatedAttempt is not null,
                "Revoking older challenge versions invalidated a fresh or unrelated ticket.");
        }
        tickets.RevokeOperator(account);
        using (var consumeUnrelated = tickets.TryBeginAttempt(unrelated.Ticket))
        {
            Ensure(consumeUnrelated?.TryConsume() == true, "The unrelated MFA ticket could not be retired.");
        }

        for (var index = 0; index < OperatorChallengeRegistry.MaximumTickets; index++)
        {
            Ensure(tickets.TryCreate(Guid.NewGuid(), 1, OperatorChallengeKind.Login) is not null,
                "The challenge registry reached its global bound early.");
        }
        Ensure(tickets.TryCreate(Guid.NewGuid(), 1, OperatorChallengeKind.Login) is null, "The challenge registry exceeded its global bound.");
        clock.Advance(TimeSpan.FromMinutes(5));
        Ensure(tickets.TryCreate(Guid.NewGuid(), 1, OperatorChallengeKind.Login) is not null,
            "An expired ticket prevented a new admission.");
    }

    private static void VerifySessions()
    {
        var clock = new TestClock();
        var sessions = new OperatorSessionRegistry(clock);
        var account = Guid.NewGuid();
        var other = Guid.NewGuid();
        var session = sessions.TryCreate(account, 5)!;
        var unrelated = sessions.TryCreate(other, 1)!;
        Ensure(session.ExpiresUtc == Start.AddMinutes(15) && sessions.CountActive(account, 5) == 1 &&
               sessions.IsActive(session.SessionId, account, 5) && !sessions.IsActive(session.SessionId, account, 4) &&
               !sessions.IsActive(session.SessionId, other, 5), "The session registry did not bind the account and security version.");
        Ensure(!new OperatorSessionRegistry(clock).IsActive(session.SessionId, account, 5), "A session survived a new registry.");
        Ensure(sessions.Revoke(session.SessionId) && !sessions.Revoke(session.SessionId) && sessions.CountActive(account, 5) == 0,
            "Revocation did not remove the exact session once.");
        var stale = sessions.TryCreate(account, 4)!;
        var current = sessions.TryCreate(account, 5)!;
        sessions.RevokeOlderOperatorVersions(account, 5);
        Ensure(!sessions.IsActive(stale.SessionId, account, 4) && sessions.IsActive(current.SessionId, account, 5),
            "Revoking older session versions removed a fresh session.");
        sessions.RevokeOperator(account);
        for (var index = 0; index < OperatorSessionRegistry.MaximumSessionsPerAccount; index++)
        {
            Ensure(sessions.TryCreate(account, 5) is not null, "The account session limit was reached early.");
        }
        Ensure(sessions.TryCreate(account, 5) is null && sessions.CountActive(account, 5) == OperatorSessionRegistry.MaximumSessionsPerAccount,
            "The account session limit was not enforced.");
        sessions.RevokeOperator(account);
        Ensure(sessions.CountActive(account, 5) == 0 && sessions.IsActive(unrelated.SessionId, other, 1),
            "Revoking one account's sessions affected another account.");
        clock.Advance(TimeSpan.FromMinutes(15));
        clock.StepWall(TimeSpan.FromDays(-5));
        Ensure(!sessions.IsActive(unrelated.SessionId, other, 1), "A session survived its monotonic deadline.");
        for (var index = 0; index < OperatorSessionRegistry.MaximumSessions; index++)
        {
            Ensure(sessions.TryCreate(Guid.NewGuid(), 1) is not null, "The session registry reached its global bound early.");
        }
        Ensure(sessions.TryCreate(Guid.NewGuid(), 1) is null, "The session registry exceeded its global bound.");
    }

    private static void VerifySecretProtection()
    {
        var protection = new WindowsOperatorMfaSecretProtection();
        Ensure(protection.IsSupported == OperatingSystem.IsWindows(), "Production advertised an unsupported secret protector.");
        var secret = "12345678901234567890123456789012"u8.ToArray();
        try
        {
            if (!protection.IsSupported)
            {
                EnsureThrows<PlatformNotSupportedException>(() => protection.Protect(secret));
                return;
            }

            var backup = new WindowsBackupKeyProtection();
            var ciphertext = protection.Protect(secret);
            var decrypted = protection.Unprotect(ciphertext);
            try
            {
                Ensure(!ciphertext.AsSpan().SequenceEqual(secret) && decrypted.AsSpan().SequenceEqual(secret),
                    "Machine DPAPI did not round-trip the TOTP secret as ciphertext.");
                EnsureThrows<CryptographicException>(() => backup.Unprotect(ciphertext));
                EnsureThrows<CryptographicException>(() => protection.Unprotect(backup.Protect(secret)));

                // Recreate a record with the previous Windows protection purpose and a SHA-1 profile.
                var legacy = "12345678901234567890"u8;
                var legacyCiphertext = MachineDpapiSecretProtection.Transform(legacy,
                    "SentinelAI/Core/operator-totp-secret/v1", "Test fixture protection failed.", protect: true);
                var legacyPlaintext = protection.Unprotect(legacyCiphertext);
                try
                {
                    Ensure(legacyPlaintext.AsSpan().SequenceEqual(legacy), "The existing protected MFA factor could not be read.");
                    EnsureThrows<CryptographicException>(() => protection.Protect("12345678901234567890"u8));
                }
                finally { CryptographicOperations.ZeroMemory(legacyPlaintext); }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(decrypted);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    private static void EnsureThrows<TException>(Action action) where TException : Exception
    {
        try
        {
            action();
        }
        catch (TException)
        {
            return;
        }

        throw new InvalidOperationException("An unsupported protection operation was accepted.");
    }

    private static void Ensure(bool condition, string message)
    {
        if (!condition)
        {
            throw new InvalidOperationException(message);
        }
    }

    private sealed class TestClock : TimeProvider
    {
        private DateTimeOffset _wall = Start;
        private long _timestamp;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override DateTimeOffset GetUtcNow() => _wall;
        public override long GetTimestamp() => _timestamp;

        public void Advance(TimeSpan by)
        {
            _wall += by;
            _timestamp += by.Ticks;
        }

        public void StepWall(TimeSpan by) => _wall += by;
    }
}
