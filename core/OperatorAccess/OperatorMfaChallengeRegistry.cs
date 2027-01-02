using System.Security.Cryptography;

namespace SentinelAI.Core.OperatorAccess;

internal enum OperatorChallengeKind
{
    Login,
    Enrollment
}

internal sealed record OperatorChallenge(Guid Ticket, DateTimeOffset ExpiresUtc)
{
    public override string ToString() => nameof(OperatorChallenge);
}

/// <summary>Short-lived MFA tickets with a single in-flight verification and bounded attempts.</summary>
internal sealed class OperatorChallengeRegistry : IDisposable
{
    public static TimeSpan Lifetime { get; } = TimeSpan.FromMinutes(5);
    public const int MaximumAttempts = 5;
    internal const int MaximumTickets = 256;
    internal const int MaximumTicketsPerAccount = 4;

    private readonly object _gate = new();
    private readonly Dictionary<Guid, Entry> _tickets = new();
    private readonly TimeProvider _time;
    private readonly ITimer _cleanup;
    private bool _disposed;

    public OperatorChallengeRegistry(TimeProvider time)
    {
        _time = time;
        var interval = TimeSpan.FromMinutes(1);
        _cleanup = time.CreateTimer(static state => ((OperatorChallengeRegistry)state!).Expire(), this, interval, interval);
    }

    public OperatorChallenge? TryCreate(Guid accountId, long securityVersion, OperatorChallengeKind kind,
        ReadOnlySpan<byte> pendingSecret = default, IReadOnlyList<byte[]>? pendingRecoveryHashes = null,
        string? pendingPasswordHash = null)
    {
        if (accountId == Guid.Empty || securityVersion < 0 || !IsValidPayload(kind, pendingSecret, pendingRecoveryHashes))
        {
            throw new ArgumentException("The operator challenge is invalid.");
        }

        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            var now = _time.GetTimestamp();
            RemoveExpired(now);
            if (_tickets.Count >= MaximumTickets ||
                _tickets.Values.Count(entry => entry.AccountId == accountId) >= MaximumTicketsPerAccount)
            {
                return null;
            }

            var ticket = Guid.NewGuid();
            _tickets.Add(ticket, new Entry(accountId, securityVersion, kind, now, pendingSecret.ToArray(),
                CopyRecoveryHashes(pendingRecoveryHashes), pendingPasswordHash));
            return new OperatorChallenge(ticket, _time.GetUtcNow() + Lifetime);
        }
    }

    public OperatorChallengeAttempt? TryBeginAttempt(Guid ticket)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            RemoveExpired(_time.GetTimestamp());
            if (!_tickets.TryGetValue(ticket, out var entry) || entry.InProgress || entry.Attempts >= MaximumAttempts)
            {
                return null;
            }

            entry.InProgress = true;
            entry.Attempts++;
            return new OperatorChallengeAttempt(this, ticket, entry.Attempts, entry.AccountId,
                entry.SecurityVersion, entry.Kind, entry.PendingSecret.ToArray(), CopyRecoveryHashes(entry.PendingRecoveryHashes), entry.PendingPasswordHash);
        }
    }

    public void RevokeOperator(Guid accountId) => RevokeAccount(accountId, null);

    public void RevokeOlderOperatorVersions(Guid accountId, long securityVersion) => RevokeAccount(accountId, securityVersion);

    private void RevokeAccount(Guid accountId, long? securityVersion)
    {
        lock (_gate)
        {
            foreach (var (ticket, entry) in _tickets)
            {
                if (entry.AccountId == accountId &&
                    (securityVersion is null || entry.SecurityVersion < securityVersion.Value))
                {
                    Remove(ticket, entry);
                }
            }
        }
    }

    public void Dispose()
    {
        _cleanup.Dispose();
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            foreach (var entry in _tickets.Values)
            {
                Clear(entry.PendingSecret, entry.PendingRecoveryHashes);
            }

            _tickets.Clear();
        }
    }

    internal bool EndAttempt(Guid ticket, int attempt, bool consume)
    {
        lock (_gate)
        {
            if (!_tickets.TryGetValue(ticket, out var entry) || !entry.InProgress || entry.Attempts != attempt)
            {
                return false;
            }

            if (_time.GetElapsedTime(entry.Issued, _time.GetTimestamp()) >= Lifetime)
            {
                Remove(ticket, entry);
                return false;
            }

            if (consume || entry.Attempts >= MaximumAttempts)
            {
                Remove(ticket, entry);
            }
            else
            {
                entry.InProgress = false;
            }

            return true;
        }
    }

    internal static void Clear(byte[] secret, IReadOnlyList<byte[]> recoveryHashes)
    {
        CryptographicOperations.ZeroMemory(secret);
        foreach (var hash in recoveryHashes)
        {
            CryptographicOperations.ZeroMemory(hash);
        }
    }

    private void Expire()
    {
        lock (_gate)
        {
            RemoveExpired(_time.GetTimestamp());
        }
    }

    private void RemoveExpired(long now)
    {
        foreach (var (ticket, entry) in _tickets)
        {
            if (_time.GetElapsedTime(entry.Issued, now) >= Lifetime)
            {
                Remove(ticket, entry);
            }
        }
    }

    private void Remove(Guid ticket, Entry entry)
    {
        _tickets.Remove(ticket);
        Clear(entry.PendingSecret, entry.PendingRecoveryHashes);
    }

    private static bool IsValidPayload(OperatorChallengeKind kind, ReadOnlySpan<byte> secret, IReadOnlyList<byte[]>? hashes) =>
        kind switch
        {
            OperatorChallengeKind.Login => secret.IsEmpty && hashes is null,
            OperatorChallengeKind.Enrollment => secret.Length == OperatorMfa.SecretLength &&
                                                hashes is { Count: OperatorMfa.RecoveryCodeCount } &&
                                                hashes.All(hash => hash is { Length: SHA256.HashSizeInBytes }),
            _ => false
        };

    private static byte[][] CopyRecoveryHashes(IReadOnlyList<byte[]>? hashes) =>
        hashes is null ? [] : hashes.Select(hash => hash.ToArray()).ToArray();

    private sealed class Entry(Guid accountId, long securityVersion, OperatorChallengeKind kind, long issued,
        byte[] pendingSecret, byte[][] pendingRecoveryHashes, string? pendingPasswordHash = null)
    {
        public Guid AccountId { get; } = accountId;
        public long SecurityVersion { get; } = securityVersion;
        public OperatorChallengeKind Kind { get; } = kind;
        public long Issued { get; } = issued;
        public byte[] PendingSecret { get; } = pendingSecret;
        public byte[][] PendingRecoveryHashes { get; } = pendingRecoveryHashes;
        public string? PendingPasswordHash { get; } = pendingPasswordHash;
        public int Attempts { get; set; }
        public bool InProgress { get; set; }
    }
}

/// <summary>The caller owns this disposable copy for one attempt, including while storage is awaited.</summary>
internal sealed class OperatorChallengeAttempt(OperatorChallengeRegistry registry, Guid ticket, int attempt,
    Guid accountId, long securityVersion, OperatorChallengeKind kind, byte[] pendingSecret, byte[][] pendingRecoveryHashes, string? pendingPasswordHash = null)
    : IDisposable
{
    private int _disposed;

    public Guid AccountId { get; } = accountId;
    public long SecurityVersion { get; } = securityVersion;
    public OperatorChallengeKind Kind { get; } = kind;
    internal string? PendingPasswordHash => pendingPasswordHash;
    public ReadOnlyMemory<byte> PendingSecret => pendingSecret;
    public IReadOnlyList<byte[]> PendingRecoveryHashes => pendingRecoveryHashes;

    public bool TryConsume() =>
        Volatile.Read(ref _disposed) == 0 && registry.EndAttempt(ticket, attempt, consume: true);

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            registry.EndAttempt(ticket, attempt, consume: false);
            OperatorChallengeRegistry.Clear(pendingSecret, pendingRecoveryHashes);
        }
    }
}
