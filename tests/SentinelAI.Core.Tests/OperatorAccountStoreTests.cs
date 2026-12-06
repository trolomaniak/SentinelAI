using System.Security.Cryptography;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using SentinelAI.Contracts.OperatorAccess;
using SentinelAI.Core.OperatorAccess;
using SentinelAI.Core.Persistence;

internal static class OperatorAccountStoreTests
{
    private const string OwnerName = "Synthetic Legacy Owner";
    private const string OwnerPassword = "Synthetic owner old password!";
    private const string NewOwnerPassword = "Synthetic owner new password!";
    private const string TechnicianName = "test-technician";
    private static int _checks;

    internal static async Task RunAsync()
    {
        _checks = 0;
        var directory = Path.Combine(Path.GetTempPath(), "sentinelai-operator-store-" + Guid.NewGuid().ToString("N"));
        try
        {
            var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["SentinelAI:DataDirectory"] = directory
            }).Build();
            var hasher = new PasswordHasher<AdminRecord>(Options.Create(new PasswordHasherOptions { IterationCount = AdminStore.PasswordHashIterations }));
            var admins = new AdminStore(configuration, hasher, NullLogger<AdminStore>.Instance);
            Check(await admins.InitializeWithCredentialsAsync(OwnerName, OwnerPassword) == AdministratorInitializationResult.Created,
                "Could not seed the legacy setup credentials.");
            using var protector = new FixtureProtection();
            var store = new OperatorAccountStore(admins, protector);
            await store.InitializeAsync();
            var owner = (await store.FindByUsernameAsync("  SYNTHETIC LEGACY OWNER  "))!;
            Check(owner is { IsOwner: true, Enabled: true, Role: OperatorAccessContract.Administrator,
                      MfaState: "optional", Version: 1, SecurityVersion: 1, LastSignInUtc: null } && owner.AccountId != Guid.Empty &&
                  hasher.VerifyHashedPassword(new(OwnerName, owner.PasswordHash), owner.PasswordHash, OwnerPassword) != PasswordVerificationResult.Failed,
                "Legacy setup did not become the same authenticated owner.");
            await new OperatorAccountStore(admins, protector).InitializeAsync();
            Check(await store.FindAsync(owner.AccountId) == owner && (await store.ListAsync()).Count == 1,
                "Reinitialization recreated the owner or changed the original identity.");
            Check((await store.UpdateAsync(owner.AccountId, owner.Version, OperatorAccessContract.Reader, true)).Outcome ==
                      OperatorAccountWriteOutcome.Rejected &&
                  (await store.UpdateAsync(owner.AccountId, owner.Version, OperatorAccessContract.Administrator, false)).Outcome ==
                      OperatorAccountWriteOutcome.Rejected && await store.FindAsync(owner.AccountId) == owner,
                "A role change could disable or demote the owner.");

            var now = new DateTimeOffset(2099, 1, 5, 9, 0, 0, TimeSpan.Zero);
            Check(await store.RecordSignInAsync(owner.AccountId, owner.SecurityVersion, now) &&
                  await store.RecordSignInAsync(owner.AccountId, owner.SecurityVersion, now.AddMinutes(-1)) &&
                  await store.FindAsync(owner.AccountId) is { Version: 1, SecurityVersion: 1, LastSignInUtc: { } latest } && latest == now,
                "Signing in altered account versions or overwrote a newer sign-in.");

            var ownerHash = hasher.HashPassword(new(OwnerName, string.Empty), NewOwnerPassword);
            var rotated = await store.ResetPasswordAsync(owner.AccountId, owner.Version, ownerHash);
            Check(rotated is { Outcome: OperatorAccountWriteOutcome.Saved, Account: { Version: 2, SecurityVersion: 2 } } &&
                  rotated.Account.LastSignInUtc == now && (await admins.FindByUsernameAsync(OwnerName))?.PasswordHash == ownerHash &&
                  !await store.RecordSignInAsync(owner.AccountId, owner.SecurityVersion, now.AddSeconds(1)),
                "The owner's password did not update setup's legacy credentials and revoke previous security state together.");

            var passwordHash = hasher.HashPassword(new(TechnicianName, string.Empty), "Synthetic technician password!");
            var created = await store.CreateAsync(TechnicianName, passwordHash, OperatorAccessContract.Technician);
            Check(created is { Outcome: OperatorAccountWriteOutcome.Saved, Account: { IsOwner: false, Enabled: true,
                      MfaState: "enrollmentRequired", Role: OperatorAccessContract.Technician, Version: 1, SecurityVersion: 1 } },
                "A new operator did not receive a distinct identity and enrollment requirement.");
            var technician = created.Account!;
            Check(technician.AccountId != owner.AccountId && (await store.FindByUsernameAsync("TEST-TECHNICIAN")) == technician &&
                  (await store.CreateAsync("TEST-TECHNICIAN", passwordHash, OperatorAccessContract.Reader)).Outcome == OperatorAccountWriteOutcome.Conflict &&
                  (await store.CreateAsync("invalid role", passwordHash, "owner")).Outcome == OperatorAccountWriteOutcome.Rejected &&
                  await admins.FindByUsernameAsync(TechnicianName) is null && (await store.ListAsync())[0].IsOwner,
                "Username comparison, allowed roles, or the boundary between setup and operator identity changed.");
            await VerifyActingPermissionAsync(store, rotated.Account!, technician, passwordHash);
            await VerifyMfaAsync(admins, store, technician, owner, now);
            await VerifyLimitAsync(store, passwordHash);
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }

        Console.WriteLine($"Operator account store tests passed ({_checks} assertions: migration, owner invariant, security versions, TOTP replay, recovery codes, sign-in time and bounds).");
    }

    private static async Task VerifyActingPermissionAsync(OperatorAccountStore store, OperatorAccount owner,
        OperatorAccount technician, string passwordHash)
    {
        var ownerActor = new OperatorMutationActor(owner.AccountId, owner.SecurityVersion);
        var created = await store.CreateAsync("delegated-administrator", passwordHash, OperatorAccessContract.Administrator,
            actor: ownerActor);
        Check(created is { Outcome: OperatorAccountWriteOutcome.Saved, Account: not null },
            "The current owner could not create a delegated administrator.");
        var delegated = created.Account!;
        var previousActor = new OperatorMutationActor(delegated.AccountId, delegated.SecurityVersion);
        Check((await store.ResetPasswordAsync(owner.AccountId, owner.Version, passwordHash, actor: previousActor)).Outcome ==
                  OperatorAccountWriteOutcome.Unauthorized && (await store.FindAsync(owner.AccountId))?.PasswordHash == owner.PasswordHash,
            "A different administrator changed the owner's password.");

        var demoted = await store.UpdateAsync(delegated.AccountId, delegated.Version, OperatorAccessContract.Reader, true,
            actor: ownerActor);
        Check(demoted is { Outcome: OperatorAccountWriteOutcome.Saved, Account: { } latest } &&
              (await store.CreateAsync("stale-create", passwordHash, OperatorAccessContract.Reader, actor: previousActor)).Outcome ==
                  OperatorAccountWriteOutcome.Unauthorized &&
              (await store.UpdateAsync(technician.AccountId, technician.Version, OperatorAccessContract.Reader, false,
                  actor: previousActor)).Outcome == OperatorAccountWriteOutcome.Unauthorized &&
              (await store.RevokeSessionsAsync(technician.AccountId, technician.Version,
                  actor: new OperatorMutationActor(latest.AccountId, latest.SecurityVersion))).Outcome == OperatorAccountWriteOutcome.Unauthorized &&
              await store.FindAsync(technician.AccountId) == technician,
            "A previously authenticated administrator mutated accounts after losing the administrator role.");
    }

    private static async Task VerifyMfaAsync(AdminStore admins, OperatorAccountStore store, OperatorAccount technician, OperatorAccount owner,
        DateTimeOffset now)
    {
        var id = technician.AccountId;
        var secret = RandomNumberGenerator.GetBytes(20);
        var hashes = Enumerable.Range(0, 3).Select(_ => SHA256.HashData(RandomNumberGenerator.GetBytes(16))).ToArray();
        try
        {
            Check(await store.EnrollMfaAsync(id, technician.SecurityVersion, secret, 100, [hashes[0], hashes[0]]) is null &&
                  await store.EnrollMfaAsync(id, technician.SecurityVersion + 1, secret, 100, hashes) is null,
                "Enrollment accepted duplicate recovery hashes or a stale challenge version.");
            var enrolled = await store.EnrollMfaAsync(id, technician.SecurityVersion, secret, 100, hashes);
            Check(enrolled is { MfaState: "configured", LastTotpStep: 100, SecurityVersion: 2, Version: 2 } &&
                  enrolled.ProtectedTotpSecret is { } ciphertext && !ciphertext.AsSpan().SequenceEqual(secret) &&
                  await store.EnrollMfaAsync(id, enrolled.SecurityVersion, secret, 101, hashes) is null,
                "Enrollment failed to encrypt the secret or allowed replacing an existing factor.");
            var decrypted = store.TryUnprotectMfaSecret(enrolled!);
            try { Check(decrypted is not null && decrypted.AsSpan().SequenceEqual(secret), "The stored factor could not be decrypted."); }
            finally { if (decrypted is not null) CryptographicOperations.ZeroMemory(decrypted); }

            var securityVersion = enrolled!.SecurityVersion;
            Check(!await store.TryAcceptTotpAsync(id, securityVersion, 100) &&
                  !await store.TryAcceptTotpAsync(id, securityVersion, 99) &&
                  !await store.TryAcceptTotpAsync(id, technician.SecurityVersion, 101),
                "The initial code, a previously accepted step, or a stale challenge was accepted.");
            var totpRaces = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ =>
                Task.Run(() => store.TryAcceptTotpAsync(id, securityVersion, 101))));
            Check(totpRaces.Count(accepted => accepted) == 1 && await store.FindAsync(id) is
                  { LastTotpStep: 101, SecurityVersion: 2, Version: 2 }, "Parallel requests reused one TOTP step or changed account versions.");

            Check(!await store.TryConsumeRecoveryCodeAsync(owner.AccountId, owner.SecurityVersion, hashes[0]) &&
                  !await store.TryConsumeRecoveryCodeAsync(id, technician.SecurityVersion, hashes[0]),
                "A recovery code was accepted for another identity or previous security version.");
            var recoveryRaces = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ =>
                Task.Run(() => store.TryConsumeRecoveryCodeAsync(id, securityVersion, hashes[0]))));
            Check(recoveryRaces.Count(accepted => accepted) == 1 &&
                  !await store.TryConsumeRecoveryCodeAsync(id, securityVersion, hashes[0]),
                "Parallel requests consumed the same recovery code more than once.");

            using var otherMachine = new FixtureProtection();
            var recoveredStore = new OperatorAccountStore(admins, otherMachine);
            var recovered = (await recoveredStore.FindAsync(id))!;
            Check(recoveredStore.TryUnprotectMfaSecret(recovered) is null && recovered.MfaState == "configured" &&
                  await recoveredStore.TryConsumeRecoveryCodeAsync(id, securityVersion, hashes[1]) &&
                  !await recoveredStore.TryConsumeRecoveryCodeAsync(id, securityVersion, hashes[1]),
                "A backup on a different machine lost recovery or bypassed the registered MFA requirement.");

            var disabled = await store.UpdateAsync(id, enrolled.Version, OperatorAccessContract.Reader, false);
            Check(disabled is { Outcome: OperatorAccountWriteOutcome.Saved, Account: { Enabled: false,
                      Role: OperatorAccessContract.Reader, MfaState: "configured", SecurityVersion: 3, Version: 3 } } &&
                  !await store.TryAcceptTotpAsync(id, disabled.Account.SecurityVersion, 102) &&
                  !await store.TryConsumeRecoveryCodeAsync(id, disabled.Account.SecurityVersion, hashes[2]) &&
                  !await store.RecordSignInAsync(id, disabled.Account.SecurityVersion, now),
                "Disabling an account left an authentication path open.");

            Check((await store.RevokeSessionsAsync(id, enrolled.Version)).Outcome == OperatorAccountWriteOutcome.Conflict,
                "A stale account edit revoked sessions without reviewing the current version.");
            var enabled = (await store.UpdateAsync(id, disabled.Account!.Version, OperatorAccessContract.Reader, true)).Account!;
            var revoked = (await store.RevokeSessionsAsync(id, enabled.Version)).Account!;
            Check(revoked.SecurityVersion == enabled.SecurityVersion + 1 && revoked.MfaState == "configured" &&
                  !await store.TryAcceptTotpAsync(id, enabled.SecurityVersion, 102),
                "Revoking sessions left a previous security version usable or removed MFA.");

            var reset = await store.ResetMfaAsync(id, revoked.Version);
            Check(reset is { Outcome: OperatorAccountWriteOutcome.Saved, Account: { MfaState: "enrollmentRequired",
                      LastTotpStep: null, ProtectedTotpSecret: null } } &&
                  !await store.TryConsumeRecoveryCodeAsync(id, reset.Account.SecurityVersion, hashes[2]) &&
                  !await store.TryAcceptTotpAsync(id, reset.Account.SecurityVersion, 102),
                "Resetting MFA left the previous factor or unused recovery code active.");
            var reenrolled = await store.EnrollMfaAsync(id, reset.Account!.SecurityVersion, secret, 102, [hashes[0]]);
            Check(reenrolled is { MfaState: "configured" } &&
                  !await store.TryConsumeRecoveryCodeAsync(id, reenrolled.SecurityVersion, hashes[2]),
                "An unused recovery code from before the reset was carried into the replacement enrollment.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            foreach (var hash in hashes) CryptographicOperations.ZeroMemory(hash);
        }
    }

    private static async Task VerifyLimitAsync(OperatorAccountStore store, string passwordHash)
    {
        for (var index = (await store.ListAsync()).Count; index < OperatorAccessContract.MaximumAccounts; index++)
            Check((await store.CreateAsync($"synthetic-{index}", passwordHash, OperatorAccessContract.Reader)).Outcome ==
                  OperatorAccountWriteOutcome.Saved, "An account below capacity could not be created.");

        Check((await store.ListAsync()).Count == OperatorAccessContract.MaximumAccounts &&
              (await store.CreateAsync("synthetic-over-limit", passwordHash, OperatorAccessContract.Reader)).Outcome ==
              OperatorAccountWriteOutcome.Capacity, "The storage capacity did not bound the account registry.");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException("Operator account store test: " + message);
        _checks++;
    }

    internal sealed class FixtureProtection : IOperatorMfaSecretProtection, IDisposable
    {
        private readonly byte[] _key = RandomNumberGenerator.GetBytes(32);
        public bool IsSupported => true;

        public byte[] Protect(ReadOnlySpan<byte> value)
        {
            var result = new byte[28 + value.Length];
            RandomNumberGenerator.Fill(result.AsSpan(0, 12));
            using var cipher = new AesGcm(_key, 16);
            cipher.Encrypt(result.AsSpan(0, 12), value, result.AsSpan(28), result.AsSpan(12, 16));
            return result;
        }

        public byte[] Unprotect(ReadOnlySpan<byte> value)
        {
            var result = new byte[value.Length - 28];
            using var cipher = new AesGcm(_key, 16);
            cipher.Decrypt(value[..12], value[28..], value.Slice(12, 16), result);
            return result;
        }

        public void Dispose() => CryptographicOperations.ZeroMemory(_key);
    }
}
