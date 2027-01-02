using System.Net;
using System.Text;
using System.Text.Json;
using SentinelAI.Contracts.OperatorAccess;
using SentinelAI.Desktop.Foundation;
using SentinelAI.Localization;

internal static class AccountsSessionsTests
{
    private const string Path = "/api/admin/operators";
    private const string SyntheticPassword = "synthetic-operator-pass";
    private static readonly OperatorAccountSummary Owner =
        new(Guid.Parse("cb86b8f5-52f5-4db4-beb2-559ad7363d3a"), "local-owner", OperatorAccessContract.Administrator,
            true, true, "optional", 2, 1, new DateTimeOffset(2026, 12, 4, 12, 35, 40, TimeSpan.Zero));
    private static readonly OperatorAccountSummary Reader =
        new(Guid.Parse("1af42f86-5b74-4c43-9423-e2f9632fe48e"), "desk-reader", OperatorAccessContract.Reader,
            false, true, "enrollmentRequired", 1, 0);
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private static int _checks;

    internal static async Task<int> RunAsync()
    {
        _checks = 0;
        await VerifyTransportAsync();
        await VerifyWorkspaceAsync();
        Console.WriteLine($"Desktop operator accounts and sessions: {_checks} assertions passed.");
        return _checks;
    }

    private static async Task VerifyTransportAsync()
    {
        var trust = new Trust();
        using var handler = new Handler();
        using var client = new HttpAuthenticationClient(trust, handler);
        Check((await client.ListAccountsAsync(default)).Outcome == ComputerEnrollmentOutcome.Unauthenticated && handler.Count == 0,
            "The accounts workspace sent a request before authentication.");
        Check((await client.SignInAsync(Owner.Username, SyntheticPassword.AsMemory(), default)).Outcome == AuthenticationOutcome.Authenticated,
            "The accounts transport fixture could not sign in.");
        handler.Answer = () => Json(new OperatorAccountList([Owner, Reader]));
        var list = await client.ListAccountsAsync(default);
        Check(list is { Outcome: ComputerEnrollmentOutcome.Success, Value.Items.Count: 2 } &&
            list.Value.Items[0] == Owner && list.Value.Items[1] == Reader && handler.LastPath == Path && handler.LastMethod == HttpMethod.Get &&
            handler.Authorization == "Bearer synthetic-accounts-token", "The response lost account details, expected route or authorization.");

        var count = handler.Count;
        Check((await client.CreateAccountAsync("bad login", OperatorAccessContract.Technician, SyntheticPassword.AsMemory(), default)).Outcome ==
              ComputerEnrollmentOutcome.Rejected &&
            (await client.ResetAccountPasswordAsync(Reader.AccountId, Reader.Version, "short".AsMemory(), default)).Outcome ==
              ComputerEnrollmentOutcome.Rejected && handler.Count == count, "Invalid input reached the transport.");
        var shortScalarPassword = string.Concat(Enumerable.Repeat("🚦", 8));
        Check((await client.ResetAccountPasswordAsync(Reader.AccountId, Reader.Version, shortScalarPassword.AsMemory(), default)).Outcome ==
              ComputerEnrollmentOutcome.Rejected &&
              (await client.CreateAccountAsync("synthetic-login", OperatorAccessContract.Technician,
                  "Synthetic malformed \ud800".AsMemory(), default)).Outcome == ComputerEnrollmentOutcome.Rejected &&
              handler.Count == count, "A short Unicode or ill-formed password reached the transport.");

        handler.Answer = () => Json(Reader);
        var created = await client.CreateAccountAsync(Reader.Username, Reader.Role, SyntheticPassword.AsMemory(), default);
        using (var json = JsonDocument.Parse(handler.LastBody!))
            Check(created.Value == Reader && handler.LastPath == Path && handler.LastMethod == HttpMethod.Post &&
                json.RootElement.GetProperty("password").GetString() == SyntheticPassword &&
                json.RootElement.GetProperty("username").GetString() == Reader.Username &&
                json.RootElement.GetProperty("role").GetString() == Reader.Role,
                "The account create request changed its inputs or route.");

        var target = Reader with { Role = OperatorAccessContract.Technician, Enabled = false, Version = 2 };
        handler.Answer = () => Json(target);
        var accountPath = $"{Path}/{Reader.AccountId:D}";
        var updated = await client.UpdateAccountAsync(Reader.AccountId, new(Reader.Version, target.Role, target.Enabled), default);
        using (var json = JsonDocument.Parse(handler.LastBody!))
            Check(updated.Value == target && handler.LastPath == accountPath && handler.LastMethod == HttpMethod.Put &&
                json.RootElement.GetProperty("expectedVersion").GetInt64() == Reader.Version &&
                !json.RootElement.GetProperty("enabled").GetBoolean(), "The access update was not bound to the displayed account version.");

        handler.Answer = () => Json(target with { DisplayName = "Alex", MustChangePassword = true });
        var named = await client.UpdateAccountAsync(Reader.AccountId, new(Reader.Version, target.Role, target.Enabled, "Alex"), default);
        Check(named.Value is { DisplayName: "Alex", MustChangePassword: true } &&
            handler.LastBody!.Contains("displayName", StringComparison.Ordinal), "Profile metadata did not round-trip.");
        handler.Answer = () => Json(target with { DisplayName = "invalid\nlabel" });
        Check((await client.UpdateAccountAsync(Reader.AccountId, new(Reader.Version, target.Role, target.Enabled), default)).Outcome ==
            ComputerEnrollmentOutcome.InvalidResponse, "Desktop accepted a multiline display name.");
        var legacyName = "Łukasz " + string.Concat(Enumerable.Repeat("\U0001F9EA",
            OperatorAccessContract.MaximumLegacyUsernameLength - "Łukasz ".Length));
        var legacy = new OperatorAccountSummary(Guid.NewGuid(), legacyName, OperatorAccessContract.Administrator, false, true,
            "optional", 1, 0);
        var caseVariant = legacy with { AccountId = Guid.NewGuid(), Username = "ł" + legacyName[1..] };
        handler.Answer = () => Json(new OperatorAccountList([Owner, legacy, caseVariant]));
        var legacyList = await client.ListAccountsAsync(default);
        Check(legacyList.Value?.Items.SequenceEqual([Owner, legacy, caseVariant]) == true,
            "The account list rejected migrated administrators with long Unicode names and optional MFA.");
        count = handler.Count;
        Check((await client.CreateAccountAsync(legacy.Username, legacy.Role, SyntheticPassword.AsMemory(), default)).Outcome ==
            ComputerEnrollmentOutcome.Rejected && handler.Count == count, "Accepting migrated names relaxed new-account validation.");
        var changedLegacy = legacy with { Version = 2, Role = OperatorAccessContract.Technician };
        handler.Answer = () => Json(changedLegacy);
        Check((await client.UpdateAccountAsync(legacy.AccountId, new(legacy.Version, changedLegacy.Role, true), default)).Value == changedLegacy,
            "A role change on a migrated account was reported as invalid.");
        var resetLegacy = changedLegacy with { Version = 3, MfaState = "enrollmentRequired" };
        handler.Answer = () => Json(resetLegacy);
        Check((await client.ResetAccountMfaAsync(legacy.AccountId, changedLegacy.Version, default)).Value == resetLegacy,
            "An MFA reset on a migrated account was reported as invalid.");

        handler.Answer = () => Json(target);
        Check((await client.ResetAccountPasswordAsync(Reader.AccountId, 1, SyntheticPassword.AsMemory(), default)).Value == target &&
            handler.LastPath == accountPath + "/password" && handler.LastMethod == HttpMethod.Post, "Password reset used an unexpected route.");
        Check((await client.ResetAccountMfaAsync(Reader.AccountId, 1, default)).Value == target &&
            handler.LastPath == accountPath + "/mfa/reset" && handler.LastMethod == HttpMethod.Post, "MFA reset used an unexpected route.");
        Check((await client.RevokeAccountSessionsAsync(Reader.AccountId, 1, default)).Value == target &&
            handler.LastPath == accountPath + "/sessions/revoke" && handler.LastMethod == HttpMethod.Post, "Session revocation used an unexpected route.");

        handler.Answer = () => Json(Owner);
        Check((await client.RevokeAccountSessionsAsync(Reader.AccountId, 1, default)).Outcome == ComputerEnrollmentOutcome.InvalidResponse,
            "A different account was returned as the mutation target.");
        foreach (var (code, outcome) in new[]
                 {
                     (HttpStatusCode.BadRequest, ComputerEnrollmentOutcome.Rejected),
                     (HttpStatusCode.Forbidden, ComputerEnrollmentOutcome.Forbidden),
                     (HttpStatusCode.NotFound, ComputerEnrollmentOutcome.NotFound),
                     (HttpStatusCode.Conflict, ComputerEnrollmentOutcome.Conflict)
                 })
        {
            handler.Answer = () => new HttpResponseMessage(code);
            Check((await client.ResetAccountMfaAsync(Reader.AccountId, 1, default)).Outcome == outcome,
                "Core's account mutation rejection was misclassified.");
        }

        foreach (var malformed in new OperatorAccountList[]
                 {
                     new([Owner, Owner]), new([Reader]), new([Owner with { Enabled = false }]),
                     new([Owner, Reader with { MfaState = "unknown" }]),
                     new([Owner, legacy with { Username = legacyName + "x" }]),
                     new([Owner, legacy, caseVariant with { Username = legacyName }]),
                     new([Owner, Reader with { LastSignInUtc = Owner.LastSignInUtc!.Value.ToOffset(TimeSpan.FromHours(2)) }])
                 })
        {
            handler.Answer = () => Json(malformed);
            Check((await client.ListAccountsAsync(default)).Outcome == ComputerEnrollmentOutcome.InvalidResponse,
                "A contradictory account list was accepted.");
        }
        handler.Answer = () => Json(new { items = new[] { Owner }, bearer = "unexpected" });
        Check((await client.ListAccountsAsync(default)).Outcome == ComputerEnrollmentOutcome.InvalidResponse, "Unexpected response data was accepted.");
        trust.Allowed = false;
        count = handler.Count;
        Check((await client.ListAccountsAsync(default)).Outcome == ComputerEnrollmentOutcome.UntrustedConnection && handler.Count == count,
            "The transport exposed a bearer to an untrusted Core.");
    }

    private static async Task VerifyWorkspaceAsync()
    {
        var oldLanguage = Localizer.Current;
        Localizer.Use(UiLanguage.English);
        try
        {
            var client = new WorkspaceClient();
            using var model = new AccountsSessionsViewModel(client);
            var ended = 0;
            model.SessionExpired += (_, _) => ended++;
            await model.RefreshAsync("another-admin");
            Check(model.Accounts.Select(row => row.Account).SequenceEqual([Owner, Reader]) &&
                model.Accounts[0].LastSignInText.Contains("2026-12-04 12:35:40 UTC", StringComparison.Ordinal) &&
                model.Accounts[0].SessionText.EndsWith("1", StringComparison.Ordinal), "Account metadata did not reach the workspace.");
            model.OpenAccount(model.Accounts[0]);
            model.PromptMfaReset();
            model.PromptRevocation();
            await model.ResetPasswordAsync(SyntheticPassword.AsMemory());
            Check(model.IsOwnerSelected && !model.CanEditAccess && !model.CanResetCredentials && !model.CanRevokeSessions &&
                !model.ShowsConfirmation && client.Writes == 0, "One administrator could modify the original administrator’s account.");

            model.Back();
            model.BeginCreate();
            model.NewUsername = "bad login";
            await model.CreateAsync(SyntheticPassword.AsMemory());
            Check(model.ShowsCreate && client.Writes == 0 && model.StatusText.Contains("3–64", StringComparison.Ordinal),
                "The workspace did not validate the name before submitting.");
            model.NewUsername = "service-desk";
            model.NewRole = OperatorAccessContract.Technician;
            await model.CreateAsync(SyntheticPassword.AsMemory());
            Check(model.SelectedAccount is { Username: "service-desk", Account.Role: OperatorAccessContract.Technician } &&
                client.Writes == 1 && string.IsNullOrEmpty(model.NewUsername), "The created account was not selected or the draft was kept.");

            model.DraftDisplayName = "  Alex  ";
            Check(model.CanSaveAccess, "A display-name change alone could not be saved.");
            model.DraftEnabled = false;
            model.DraftRole = OperatorAccessContract.Reader;
            await model.SaveAccessAsync();
            Check(model.SelectedAccount?.Account is { Enabled: false, Role: OperatorAccessContract.Reader, Version: 2, DisplayName: "Alex" },
                "Role and active-state changes did not appear on the account.");
            model.PromptMfaReset();
            model.CancelConfirmation();
            await model.ConfirmAsync();
            Check(client.Writes == 2, "Canceling the confirmation still reset MFA.");
            model.PromptMfaReset();
            await model.ConfirmAsync();
            Check(client.Writes == 3 && model.SelectedAccount?.Account.Version == 3, "The confirmed MFA reset was not applied.");

            client.NextWrite = ComputerEnrollmentOutcome.Conflict;
            await model.ResetPasswordAsync(SyntheticPassword.AsMemory());
            Check(!model.CanResetCredentials && !model.CanSaveAccess && model.StatusText.Contains("Refresh", StringComparison.Ordinal),
                "A conflicting write still allowed more writes from stale state.");
            await model.RefreshAsync();
            Check(model.CanResetCredentials, "Refreshing did not restore account access after a conflict.");

            await model.RefreshAsync("LOCAL-OWNER");
            model.OpenAccount(model.Accounts[0]);
            Check(model.IsCurrentAccount && model.CanResetCredentials && model.CanRevokeSessions && !model.CanEditAccess,
                "The original administrator could not manage their own credentials and sessions.");
            model.PromptRevocation();
            await model.ConfirmAsync();
            Check(ended == 1 && model.Accounts.Count == 0 && !model.ShowsDetail && !model.CanEdit,
                "Revoking the current operator's sessions preserved signed-in account state.");

            var delayed = new TaskCompletionSource<ComputerEnrollmentResult<OperatorAccountList>>(TaskCreationOptions.RunContinuationsAsynchronously);
            client.HeldList = delayed.Task;
            var read = model.RefreshAsync("another-admin");
            model.CloseWorkspace();
            Check(client.ListToken.IsCancellationRequested, "Leaving the workspace did not cancel its read.");
            delayed.SetResult(new(ComputerEnrollmentOutcome.Success, new([Owner, Reader])));
            await read;
            Check(model.Accounts.Count == 0 && model.ShowsList && !model.CanEdit && ended == 1,
                "A delayed response populated the closed workspace.");

            Localizer.Use(UiLanguage.Polish);
            using var localized = new AccountsSessionsViewModel(new WorkspaceClient());
            await localized.RefreshAsync("another-admin");
            Check(localized.Roles.Select(role => role.Label).SequenceEqual(["Czytelnik", "Technik", "Administrator"]) &&
                localized.Accounts[0].AccessText.Contains("Administrator założyciel", StringComparison.Ordinal) &&
                localized.Accounts[1].AccessText.Contains("Wymagana konfiguracja MFA", StringComparison.Ordinal),
                "The Polish account workspace omitted a role or MFA translation.");
        }
        finally { Localizer.Use(oldLanguage); }
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
        _checks++;
    }

    private static HttpResponseMessage Json<T>(T value) => new(HttpStatusCode.OK)
    {
        Content = new StringContent(JsonSerializer.Serialize(value, JsonOptions), Encoding.UTF8, "application/json")
    };

    private sealed class Trust : ICoreEndpointTrust
    {
        public bool Allowed { get; set; } = true;
        public Task<bool> IsTrustedAsync(Uri origin, CancellationToken cancellationToken) => Task.FromResult(Allowed);
    }

    private sealed class Handler : HttpMessageHandler
    {
        public Func<HttpResponseMessage> Answer { get; set; } = () => throw new InvalidOperationException("Unexpected account request.");
        public int Count { get; private set; }
        public string? LastPath { get; private set; }
        public HttpMethod? LastMethod { get; private set; }
        public string? LastBody { get; private set; }
        public string? Authorization { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            LastPath = request.RequestUri!.AbsolutePath;
            if (LastPath == "/api/auth/login") return Json(new { tokenType = "Bearer", accessToken = "synthetic-accounts-token", expiresIn = 900 });
            if (LastPath == "/api/admin/me") return Json(new { username = Owner.Username, role = Owner.Role });
            Count++;
            LastMethod = request.Method;
            LastBody = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            Authorization = request.Headers.Authorization?.ToString();
            return Answer();
        }
    }

    private sealed class WorkspaceClient : IAccountsSessionsClient
    {
        private readonly List<OperatorAccountSummary> _accounts = [Owner, Reader];
        public int Writes { get; private set; }
        public ComputerEnrollmentOutcome NextWrite { get; set; } = ComputerEnrollmentOutcome.Success;
        public Task<ComputerEnrollmentResult<OperatorAccountList>>? HeldList { get; set; }
        public CancellationToken ListToken { get; private set; }

        public Task<ComputerEnrollmentResult<OperatorAccountList>> ListAccountsAsync(CancellationToken cancellationToken)
        {
            ListToken = cancellationToken;
            return HeldList ?? Saved(new OperatorAccountList(_accounts.ToArray()));
        }

        public Task<ComputerEnrollmentResult<OperatorAccountSummary>> CreateAccountAsync(string username, string role,
            ReadOnlyMemory<char> password, CancellationToken cancellationToken)
        {
            Check(password.Span.SequenceEqual(SyntheticPassword), "Create did not receive the initial password.");
            var account = new OperatorAccountSummary(Guid.NewGuid(), username, role, false, true, "enrollmentRequired", 1, 0);
            _accounts.Add(account);
            Writes++;
            return Saved(account);
        }

        public Task<ComputerEnrollmentResult<OperatorAccountSummary>> UpdateAccountAsync(Guid accountId, OperatorAccountUpdate update,
            CancellationToken cancellationToken) => Modify(accountId, update.ExpectedVersion,
                account => account with { Role = update.Role!, Enabled = update.Enabled!.Value, DisplayName = update.DisplayName });

        public Task<ComputerEnrollmentResult<OperatorAccountSummary>> ResetAccountPasswordAsync(Guid accountId, long version,
            ReadOnlyMemory<char> password, CancellationToken cancellationToken) =>
            Modify(accountId, version, account => account with { ActiveSessions = 0 });

        public Task<ComputerEnrollmentResult<OperatorAccountSummary>> ResetAccountMfaAsync(Guid accountId, long version,
            CancellationToken cancellationToken) =>
            Modify(accountId, version, account => account with { MfaState = "enrollmentRequired", ActiveSessions = 0 });

        public Task<ComputerEnrollmentResult<OperatorAccountSummary>> RevokeAccountSessionsAsync(Guid accountId, long version,
            CancellationToken cancellationToken) => Modify(accountId, version, account => account with { ActiveSessions = 0 });

        private Task<ComputerEnrollmentResult<OperatorAccountSummary>> Modify(Guid id, long version,
            Func<OperatorAccountSummary, OperatorAccountSummary> change)
        {
            var index = _accounts.FindIndex(account => account.AccountId == id);
            Check(index >= 0 && _accounts[index].Version == version, "The workspace lost the selected account or its optimistic version.");
            Writes++;
            var outcome = NextWrite;
            NextWrite = ComputerEnrollmentOutcome.Success;
            if (outcome != ComputerEnrollmentOutcome.Success)
                return Task.FromResult(new ComputerEnrollmentResult<OperatorAccountSummary>(outcome));
            _accounts[index] = change(_accounts[index]) with { Version = version + 1 };
            return Saved(_accounts[index]);
        }

        private static Task<ComputerEnrollmentResult<T>> Saved<T>(T value) where T : class =>
            Task.FromResult(new ComputerEnrollmentResult<T>(ComputerEnrollmentOutcome.Success, value));
    }
}
