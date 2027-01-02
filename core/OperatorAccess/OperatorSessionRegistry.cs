using SentinelAI.Contracts.OperatorAccess;

namespace SentinelAI.Core.OperatorAccess;

internal sealed record OperatorSession(Guid SessionId, Guid AccountId, long SecurityVersion, DateTimeOffset ExpiresUtc)
{
    public override string ToString() => nameof(OperatorSession);
}

/// <summary>In-memory admission and revocation for bearer tokens. Every Core restart ends all sessions.</summary>
internal sealed class OperatorSessionRegistry(TimeProvider time)
{
    public static TimeSpan Lifetime { get; } = TimeSpan.FromMinutes(15);
    internal const int MaximumSessions = 512;
    internal const int MaximumSessionsPerAccount = 8;

    private readonly object _gate = new();
    private readonly Dictionary<Guid, Entry> _sessions = new();

    public OperatorSession? TryCreate(Guid accountId, long securityVersion)
    {
        lock (_gate)
        {
            var now = time.GetTimestamp();
            RemoveExpired(now);
            if (accountId == Guid.Empty || securityVersion < 0 || _sessions.Count >= MaximumSessions ||
                _sessions.Values.Count(item => item.Session.AccountId == accountId) >= MaximumSessionsPerAccount)
            {
                return null;
            }

            var session = new OperatorSession(Guid.NewGuid(), accountId, securityVersion, time.GetUtcNow() + Lifetime);
            _sessions.Add(session.SessionId, new Entry(session, now));
            return session;
        }
    }

    public bool IsActive(Guid sessionId, Guid accountId, long securityVersion)
    {
        lock (_gate)
        {
            if (!_sessions.TryGetValue(sessionId, out var entry))
            {
                return false;
            }

            if (time.GetElapsedTime(entry.Issued, time.GetTimestamp()) >= Lifetime)
            {
                _sessions.Remove(sessionId);
                return false;
            }

            return entry.Session.AccountId == accountId && entry.Session.SecurityVersion == securityVersion;
        }
    }

    internal bool IsRecent(Guid sessionId)
    {
        lock (_gate)
        {
            return _sessions.TryGetValue(sessionId, out var entry) &&
                time.GetElapsedTime(entry.Issued, time.GetTimestamp()) < TimeSpan.FromMinutes(5);
        }
    }

    internal IReadOnlyList<OperatorSessionInfo> List(Guid accountId, long version, Guid current)
    {
        lock (_gate)
        {
            RemoveExpired(time.GetTimestamp());
            return _sessions.Values.Where(e => e.Session.AccountId == accountId && e.Session.SecurityVersion == version)
                .OrderByDescending(e => e.Issued)
                .Select(e => new OperatorSessionInfo(e.Reference, e.Session.ExpiresUtc - Lifetime,
                    e.Session.ExpiresUtc, e.Session.SessionId == current)).ToArray();
        }
    }

    internal bool RevokeOther(Guid accountId, long version, Guid current, Guid reference)
    {
        lock (_gate)
        {
            RemoveExpired(time.GetTimestamp());
            var target = _sessions.Values.SingleOrDefault(e => e.Reference == reference &&
                e.Session.AccountId == accountId && e.Session.SecurityVersion == version && e.Session.SessionId != current);
            return target is not null && _sessions.Remove(target.Session.SessionId);
        }
    }

    public int CountActive(Guid accountId, long securityVersion)
    {
        lock (_gate)
        {
            RemoveExpired(time.GetTimestamp());
            return _sessions.Values.Count(item => item.Session.AccountId == accountId &&
                                                  item.Session.SecurityVersion == securityVersion);
        }
    }

    public bool Revoke(Guid sessionId)
    {
        lock (_gate)
        {
            return _sessions.Remove(sessionId);
        }
    }

    public void RevokeOperator(Guid accountId) => RevokeAccount(accountId, null);

    public void RevokeOlderOperatorVersions(Guid accountId, long securityVersion) => RevokeAccount(accountId, securityVersion);

    private void RevokeAccount(Guid accountId, long? securityVersion)
    {
        lock (_gate)
        {
            foreach (var (id, entry) in _sessions)
            {
                if (entry.Session.AccountId == accountId &&
                    (securityVersion is null || entry.Session.SecurityVersion < securityVersion.Value))
                {
                    _sessions.Remove(id);
                }
            }
        }
    }

    private void RemoveExpired(long now)
    {
        // Dictionary.Remove does not invalidate the enumerator on .NET; the lock still excludes other writers.
        foreach (var (id, entry) in _sessions)
        {
            if (time.GetElapsedTime(entry.Issued, now) >= Lifetime)
            {
                _sessions.Remove(id);
            }
        }
    }

    private sealed record Entry(OperatorSession Session, long Issued)
    {
        // List and revoke by an opaque reference separate from the bearer session claim.
        public Guid Reference { get; } = Guid.NewGuid();
    }
}
