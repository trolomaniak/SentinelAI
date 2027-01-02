using System.Net;
using System.Text;
using System.Text.Json;
using SentinelAI.Desktop.Foundation;

internal static class MfaTransportTests
{
    private const string Password = "synthetic-operator-password";
    private const string SixDigits = "123456";
    private const string EightDigits = "12345678";
    private const string SyntheticSecret = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFGHIJKLMNOPQRSA";
    private const string EnrollmentProfile = "sha256-8";
    private const string FirstToken = "synthetic.first-token";
    private const string SecondToken = "synthetic.second-token";
    private static readonly Guid ChallengeId = Guid.Parse("d20ec1e5-dbe8-4239-8afb-9eaa00b04b77");
    private static readonly string[] RecoveryFixture = Enumerable.Range(0, 10)
        .Select(index => $"FFFF{index:D4}-00000000-00000000-FFFFFFFF").ToArray();
    private static int _assertions;

    public static async Task<int> RunAsync()
    {
        _assertions = 0;
        await VerifySessionSecurityAsync();
        await VerifyPasswordChangeAsync();
        await VerifyWithRoleAsync();
        await EnrollAsync();
        await RejectInvalidChallengeAsync();
        await CancelStaleCompletionAsync();
        await RevokeWithoutRetainingAsync();
        Console.WriteLine($"Desktop MFA transport: {_assertions} assertions passed.");
        return _assertions;
    }

    private static async Task VerifySessionSecurityAsync()
    {
        var clock = new TestClock();
        var trust = new TestTrust();
        var current = new { reference = Guid.NewGuid(), issuedUtc = clock.Now, expiresUtc = clock.Now.AddMinutes(15), current = true };
        var other = current with { reference = Guid.NewGuid(), current = false };
        var items = new[] { current, other };
        var codes = RecoveryFixture;
        using var handler = new Handler((request, _) => Task.FromResult(request.Uri.AbsolutePath switch
        {
            "/api/auth/login" => Token(FirstToken),
            "/api/admin/me" => Json(HttpStatusCode.OK, new { username = "operator", role = "reader" }),
            "/api/auth/sessions" => Json(HttpStatusCode.OK, new { version = 1, mfaConfigured = true, recent = true, items }),
            "/api/auth/sessions/recovery-codes" => Json(HttpStatusCode.OK, new { recoveryCodes = codes }),
            "/api/auth/sessions/revoke-all" => new HttpResponseMessage(HttpStatusCode.NoContent),
            var path when path == $"/api/auth/sessions/{other.reference:D}/revoke" => new HttpResponseMessage(HttpStatusCode.NoContent),
            _ => throw new InvalidOperationException("Unexpected security route.")
        }));
        using var client = new HttpAuthenticationClient(trust, handler, timeProvider: clock);
        await client.SignInAsync("operator", Password.AsMemory(), default);
        var page = await client.ReadSessionsAsync(default);
        Check(page.Value is { Items.Count: 2, MfaConfigured: true, Recent: true } && handler.Last?.Authorization == "Bearer " + FirstToken,
            "The authenticated reader could not list sessions.");
        items = [current, current];
        Check((await client.ReadSessionsAsync(default)).Outcome == ComputerEnrollmentOutcome.InvalidResponse,
            "The session list accepted a duplicate reference.");
        Check(await client.RevokeSessionAsync(other.reference, default) == ComputerEnrollmentOutcome.Success &&
            handler.Last?.Method == HttpMethod.Post, "Session revocation did not use its opaque reference.");
        var replacement = await client.ReplaceCodesAsync(1, default);
        Check(replacement.Value?.RecoveryCodes.SequenceEqual(codes) == true &&
            !replacement.ToString().Contains(codes[0], StringComparison.Ordinal), "Invalid or unredacted recovery response.");
        codes = [.. RecoveryFixture.Skip(1), RecoveryFixture[1]];
        Check((await client.ReplaceCodesAsync(1, default)).Outcome == ComputerEnrollmentOutcome.InvalidResponse,
            "The client accepted a repeated recovery code.");
        trust.Allowed = false;
        var count = handler.Count;
        Check(await client.RevokeAllAsync(1, default) == ComputerEnrollmentOutcome.UntrustedConnection && count == handler.Count,
            "Revocation left the client after trust failed.");
    }

    private static async Task VerifyPasswordChangeAsync()
    {
        var clock = new TestClock();
        using var handler = new Handler((request, _) => Task.FromResult(request.Uri.AbsolutePath switch
        {
            "/api/auth/login" => new HttpResponseMessage(HttpStatusCode.PreconditionRequired),
            "/api/auth/change-password" => Challenge(clock),
            _ => throw new InvalidOperationException("Unexpected transport route.")
        }));
        using var client = new HttpAuthenticationClient(new TestTrust(), handler, timeProvider: clock);
        var required = await client.SignInAsync("operator", Password.AsMemory(), default);
        Check(required.Outcome == AuthenticationOutcome.PasswordChangeRequired, "Desktop did not recognize a temporary password.");
        var replacement = Password + "-personal";
        var next = await client.SignInAndChangePasswordAsync("operator", Password.AsMemory(), replacement.AsMemory(), false, default);
        using var body = JsonDocument.Parse(handler.Last!.Body!);
        Check(next.Outcome == AuthenticationOutcome.MfaRequired && handler.Last.Uri.Query == "" &&
            body.RootElement.GetProperty("newPassword").GetString() == replacement &&
            body.RootElement.GetProperty("password").GetString() == Password,
            "Password change did not use the protected sign-in flow.");
    }

    private static async Task VerifyWithRoleAsync()
    {
        var clock = new TestClock();
        var trust = new TestTrust();
        var role = "technician";
        var mfa = 0;
        using var handler = new Handler((request, _) => Task.FromResult(request.Uri.AbsolutePath switch
        {
            "/api/auth/login" => Challenge(clock),
            "/api/auth/mfa" => ++mfa == 1 ? new(HttpStatusCode.Unauthorized) : Token(FirstToken),
            "/api/admin/me" => Json(HttpStatusCode.OK, new { username = "operator", role }),
            _ => throw new InvalidOperationException("Unexpected transport route.")
        }));
        using var client = new HttpAuthenticationClient(trust, handler, timeProvider: clock);

        var first = await client.SignInAsync("operator", Password.AsMemory(), default);
        Check(first is
            {
                Outcome: AuthenticationOutcome.MfaRequired,
                Challenge: { Id: var id, Mode: MfaChallengeMode.Verify, Secret: null, RecoveryCodes: null }
            } && id == ChallengeId && first.Challenge.ExpiresUtc == clock.GetUtcNow().AddMinutes(5),
            "The password step did not return the expected independent MFA challenge.");
        Check(handler.Count == 1 && (await client.ValidateSessionAsync(default)).Status == SessionStatus.SignedOut,
            "The first factor established an authenticated session.");

        var foreign = await client.CompleteMfaAsync(Guid.NewGuid(), SixDigits.AsMemory(), default);
        var invalid = await client.CompleteMfaAsync(ChallengeId, "not-valid".AsMemory(), default);
        Check(foreign.Outcome == AuthenticationOutcome.MfaExpired && invalid.Outcome == AuthenticationOutcome.InvalidMfaCode &&
              handler.Count == 1, "An unrelated challenge or malformed code reached Core.");
        Check((await client.CompleteMfaAsync(ChallengeId, "111111".AsMemory(), default)).Outcome == AuthenticationOutcome.InvalidMfaCode &&
              (await client.ValidateSessionAsync(default)).Status == SessionStatus.SignedOut,
            "Core's proof rejection was accepted or discarded the retryable challenge.");

        var recovery = RecoveryFixture[0].ToLowerInvariant().Replace("-", "", StringComparison.Ordinal);
        var success = await client.CompleteMfaAsync(ChallengeId, recovery.AsMemory(), default);
        var proof = handler.LastMfa!;
        using var body = JsonDocument.Parse(proof.Body!);
        Check(success is { Outcome: AuthenticationOutcome.Authenticated, Role: OperatorRole.Technician, Username: "operator" } &&
              proof.Method == HttpMethod.Post && proof.Authorization is null && proof.Uri.Query.Length == 0 &&
              body.RootElement.EnumerateObject().Count() == 2 && body.RootElement.GetProperty("challengeId").GetGuid() == ChallengeId &&
              body.RootElement.GetProperty("code").GetString() == recovery && !proof.Body!.Contains(Password, StringComparison.Ordinal),
            "MFA did not exchange only the challenge and proof for a technician session.");
        Check((await client.ValidateSessionAsync(default)) is { Status: SessionStatus.Authenticated, Role: OperatorRole.Technician } &&
              (await client.CompleteMfaAsync(ChallengeId, SixDigits.AsMemory(), default)).Outcome == AuthenticationOutcome.MfaExpired,
            "A consumed challenge remained usable or the authenticated role was lost.");
        role = "reader";
        Check((await client.ValidateSessionAsync(default)).Status == SessionStatus.Unavailable &&
              (await client.ValidateSessionAsync(default)).Status == SessionStatus.SignedOut,
            "A role change in a running session did not invalidate the bearer.");
    }

    private static async Task EnrollAsync()
    {
        var clock = new TestClock();
        using var handler = new Handler((request, _) => Task.FromResult(request.Uri.AbsolutePath switch
        {
            "/api/auth/login" => Challenge(clock, "enroll", SyntheticSecret, RecoveryFixture, EnrollmentProfile),
            "/api/auth/mfa" => Token(FirstToken),
            "/api/admin/me" => Json(HttpStatusCode.OK, new { username = "operator", role = "reader" }),
            _ => throw new InvalidOperationException("Unexpected transport route.")
        }));
        using var client = new HttpAuthenticationClient(new TestTrust(), handler, timeProvider: clock);
        var first = await client.SignInForMfaEnrollmentAsync("operator", Password.AsMemory(), default);
        using var request = JsonDocument.Parse(handler.Last!.Body!);
        Check(first is { Outcome: AuthenticationOutcome.MfaRequired, Challenge: { Mode: MfaChallengeMode.Enroll } enrollment } &&
              enrollment.Secret == SyntheticSecret && enrollment.RecoveryCodes!.SequenceEqual(RecoveryFixture) &&
              request.RootElement.GetProperty("enrollMfa").GetBoolean(), "The client did not request or decode the enrollment challenge.");
        Check(!first.ToString().Contains(SyntheticSecret, StringComparison.Ordinal) &&
              !first.Challenge!.ToString().Contains(RecoveryFixture[0], StringComparison.Ordinal),
            "An authentication result exposed MFA setup material through diagnostics.");
        Check((await client.CompleteMfaAsync(ChallengeId, RecoveryFixture[0].AsMemory(), default)).Outcome == AuthenticationOutcome.InvalidMfaCode &&
              (await client.CompleteMfaAsync(ChallengeId, SixDigits.AsMemory(), default)).Outcome == AuthenticationOutcome.InvalidMfaCode &&
              handler.Count == 1, "An inactive recovery code or weaker TOTP profile was sent as the enrollment proof.");

        var finish = await client.CompleteMfaAsync(ChallengeId, EightDigits.AsMemory(), default);
        Check(finish is { Outcome: AuthenticationOutcome.Authenticated, Role: OperatorRole.Reader, Challenge: null },
            "A successful enrollment retained MFA setup material or lost the reader role.");
    }

    private static async Task RejectInvalidChallengeAsync()
    {
        var clock = new TestClock();
        var trust = new TestTrust();
        using var handler = new Handler((request, _) => Task.FromResult(Challenge(clock, "verify", SyntheticSecret)));
        using var client = new HttpAuthenticationClient(trust, handler, timeProvider: clock);
        Check((await client.SignInAsync("operator", Password.AsMemory(), default)).Outcome == AuthenticationOutcome.InvalidResponse &&
              (await client.CompleteMfaAsync(ChallengeId, SixDigits.AsMemory(), default)).Outcome == AuthenticationOutcome.MfaExpired &&
              handler.Count == 1, "Setup material in a verification challenge was accepted.");

        foreach (var (secret, profile) in new (string, string?)[]
        {
            (SyntheticSecret, null),
            (SyntheticSecret, "sha1-6"),
            (SyntheticSecret[..32], EnrollmentProfile),
            (SyntheticSecret[..^1] + "B", EnrollmentProfile)
        })
        {
            handler.Reply = (_, _) => Task.FromResult(Challenge(clock, "enroll", secret, RecoveryFixture, profile));
            Check((await client.SignInAsync("operator", Password.AsMemory(), default)).Outcome == AuthenticationOutcome.InvalidResponse,
                "Enrollment accepted an unspecified profile, a downgraded profile or a noncanonical seed.");
        }

        handler.Reply = (_, _) => Task.FromResult(Challenge(clock, totpProfile: EnrollmentProfile));
        Check((await client.SignInAsync("operator", Password.AsMemory(), default)).Outcome == AuthenticationOutcome.InvalidResponse,
            "A verification challenge accepted an enrollment-only profile.");

        handler.Reply = (_, _) => Task.FromResult(Challenge(clock));
        await client.SignInAsync("operator", Password.AsMemory(), default);
        var requestCount = handler.Count;
        clock.Now = clock.Now.AddMinutes(5);
        Check((await client.CompleteMfaAsync(ChallengeId, SixDigits.AsMemory(), default)).Outcome == AuthenticationOutcome.MfaExpired &&
              handler.Count == requestCount, "An expired challenge reached Core.");

        await client.SignInAsync("operator", Password.AsMemory(), default);
        requestCount = handler.Count;
        trust.Allowed = false;
        Check((await client.CompleteMfaAsync(ChallengeId, SixDigits.AsMemory(), default)).Outcome == AuthenticationOutcome.UntrustedConnection &&
              handler.Count == requestCount, "The proof was sent when the configured Core was no longer trusted.");
    }

    private static async Task CancelStaleCompletionAsync()
    {
        var clock = new TestClock();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var response = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var handler = new Handler((request, _) =>
        {
            if (request.Uri.AbsolutePath == "/api/auth/login")
                return Task.FromResult(Challenge(clock));
            started.TrySetResult();
            return response.Task;
        });
        using var client = new HttpAuthenticationClient(new TestTrust(), handler, timeProvider: clock);
        await client.SignInAsync("operator", Password.AsMemory(), default);
        var inFlight = client.CompleteMfaAsync(ChallengeId, EightDigits.AsMemory(), default);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await client.SignOutAsync(default);
        response.TrySetResult(Token(FirstToken));
        Check((await inFlight.WaitAsync(TimeSpan.FromSeconds(5))).Outcome != AuthenticationOutcome.Authenticated &&
              (await client.ValidateSessionAsync(default)).Status == SessionStatus.SignedOut && handler.Count == 2,
            "A proof completed after local sign-out established a session.");
    }

    private static async Task RevokeWithoutRetainingAsync()
    {
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var response = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        var logins = 0;
        using var handler = new Handler((request, _) => request.Uri.AbsolutePath switch
        {
            "/api/auth/login" => Task.FromResult(Token(++logins == 1 ? FirstToken : SecondToken)),
            "/api/admin/me" => Task.FromResult(Json(HttpStatusCode.OK, new { username = "owner", role = "administrator" })),
            "/api/auth/logout" => HoldRevocation(),
            _ => throw new InvalidOperationException("Unexpected revocation route.")
        });
        using var client = new HttpAuthenticationClient(new TestTrust(), handler);
        await client.SignInAsync("owner", Password.AsMemory(), default);
        var logout = client.SignOutAsync(default);
        try
        {
            await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            var request = handler.Last!;
            Check(request.Method == HttpMethod.Post && request.Uri.Query.Length == 0 && request.Body is null &&
                  request.Authorization == "Bearer " + FirstToken &&
                  (await client.ValidateSessionAsync(default)).Status == SessionStatus.SignedOut,
                "The old bearer was not revoked with an empty body or local sign-out waited for Core.");
            Check((await client.SignInAsync("owner", Password.AsMemory(), default)).Outcome == AuthenticationOutcome.Authenticated,
                "An outstanding revocation blocked a separate sign-in.");
        }
        finally
        {
            response.TrySetResult(new HttpResponseMessage(HttpStatusCode.NoContent));
            await logout;
        }
        Check((await client.ValidateSessionAsync(default)).Status == SessionStatus.Authenticated &&
              handler.Last!.Authorization == "Bearer " + SecondToken,
            "The old revocation invalidated the new bearer.");
        return;

        Task<HttpResponseMessage> HoldRevocation()
        {
            started.TrySetResult();
            return response.Task;
        }
    }

    private static HttpResponseMessage Challenge(TestClock clock, string mode = "verify", string? secret = null,
        string[]? recoveryCodes = null, string? totpProfile = null) => Json(HttpStatusCode.Accepted,
        new { challengeId = ChallengeId, mode, expiresUtc = clock.GetUtcNow().AddMinutes(5), secret, recoveryCodes, totpProfile });

    private static HttpResponseMessage Token(string token) =>
        Json(HttpStatusCode.OK, new { tokenType = "Bearer", accessToken = token, expiresIn = 900 });

    private static HttpResponseMessage Json<T>(HttpStatusCode status, T body) => new(status)
    {
        Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json")
    };

    private static void Check(bool success, string message)
    {
        if (!success) throw new InvalidOperationException(message);
        _assertions++;
    }

    private sealed class TestClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2099, 1, 1, 10, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class TestTrust : ICoreEndpointTrust
    {
        public bool Allowed { get; set; } = true;
        public Task<bool> IsTrustedAsync(Uri origin, CancellationToken cancellationToken) => Task.FromResult(Allowed);
    }

    private sealed record CapturedRequest(HttpMethod Method, Uri Uri, string? Authorization, string? Body);

    private sealed class Handler(Func<CapturedRequest, CancellationToken, Task<HttpResponseMessage>> reply) : HttpMessageHandler
    {
        public Func<CapturedRequest, CancellationToken, Task<HttpResponseMessage>> Reply { get; set; } = reply;
        public CapturedRequest? Last { get; private set; }
        public CapturedRequest? LastMfa { get; private set; }
        public int Count { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var captured = new CapturedRequest(request.Method, request.RequestUri!, request.Headers.Authorization?.ToString(),
                request.Content is { } content ? await content.ReadAsStringAsync(cancellationToken) : null);
            Last = captured;
            Count++;
            if (captured.Uri.AbsolutePath == "/api/auth/mfa")
                LastMfa = captured;
            return await Reply(captured, cancellationToken);
        }
    }
}
