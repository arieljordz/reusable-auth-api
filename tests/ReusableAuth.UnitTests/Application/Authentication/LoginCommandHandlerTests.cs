using Microsoft.Extensions.Logging.Abstractions;
using ReusableAuth.Application.Common.Exceptions;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Application.Common.Options;
using ReusableAuth.Application.Features.Authentication;
using ReusableAuth.Application.Features.Authentication.Commands;
using ReusableAuth.Domain.Entities;
using ReusableAuth.Domain.Enums;
using ReusableAuth.UnitTests.TestDoubles;
using Options = Microsoft.Extensions.Options.Options;

namespace ReusableAuth.UnitTests.Application.Authentication;

public sealed class LoginCommandHandlerTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 13, 9, 0, 0, TimeSpan.Zero);

    private readonly FakeIdentityService _identity = new();
    private readonly FakeSessionRepository _sessions = new();
    private readonly FakeCookieService _cookies = new();
    private readonly AccountOptions _options = new();

    private LoginCommandHandler CreateHandler() => new(
        _identity,
        _sessions,
        _cookies,
        new FakeRequestContext { IpAddress = "198.51.100.4", UserAgent = "Tests/1.0" },
        new FixedTimeProvider(Now),
        Options.Create(_options),
        NullLogger<LoginCommandHandler>.Instance);

    private static UserAccount Account(bool emailConfirmed = true, AccountStatus status = AccountStatus.Active) =>
        new(Guid.NewGuid(), "ada@example.test", "Ada", null, emailConfirmed, status, Now.AddDays(-1), null);

    private static LoginCommand Command(bool rememberMe = false) => new("ada@example.test", "Str0ng!Passw0rd#", rememberMe);

    [Theory]
    [InlineData(CredentialCheckStatus.Invalid)]
    [InlineData(CredentialCheckStatus.LockedOut)]
    public async Task InvalidOrLockedOut_ThrowsUnauthorizedWithSameGenericMessage(CredentialCheckStatus status)
    {
        _identity.CredentialResult = new CredentialCheckResult(status, null);

        var exception = await Assert.ThrowsAsync<UnauthorizedException>(
            () => CreateHandler().Handle(Command(), TestContext.Current.CancellationToken));

        Assert.Equal(AuthMessages.InvalidCredentials, exception.Message);
        Assert.Empty(_sessions.Added);
        Assert.False(_cookies.SignedIn);
    }

    [Fact]
    public async Task UnverifiedEmail_IsForbiddenWithoutSession()
    {
        _identity.CredentialResult = new CredentialCheckResult(CredentialCheckStatus.Valid, Account(emailConfirmed: false));

        var exception = await Assert.ThrowsAsync<ForbiddenAccessException>(
            () => CreateHandler().Handle(Command(), TestContext.Current.CancellationToken));

        Assert.Equal(AuthMessages.EmailNotVerified, exception.Message);
        Assert.Empty(_sessions.Added);
    }

    [Fact]
    public async Task DisabledAccount_IsForbiddenWithoutSession()
    {
        _identity.CredentialResult = new CredentialCheckResult(CredentialCheckStatus.Valid, Account(status: AccountStatus.Disabled));

        var exception = await Assert.ThrowsAsync<ForbiddenAccessException>(
            () => CreateHandler().Handle(Command(), TestContext.Current.CancellationToken));

        Assert.Equal(AuthMessages.AccountDisabled, exception.Message);
        Assert.Empty(_sessions.Added);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ValidCredentials_StartSessionSignInAndRecordLogin(bool rememberMe)
    {
        var account = Account();
        _identity.CredentialResult = new CredentialCheckResult(CredentialCheckStatus.Valid, account);

        var response = await CreateHandler().Handle(Command(rememberMe), TestContext.Current.CancellationToken);

        var session = Assert.Single(_sessions.Added);
        var expectedLifetime = rememberMe ? _options.PersistentSessionLifetime : _options.SessionLifetime;
        Assert.Equal(account.Id, session.UserId);
        Assert.Equal(rememberMe, session.IsPersistent);
        Assert.Equal(Now.Add(expectedLifetime), session.ExpiresAtUtc);
        Assert.Equal("198.51.100.4", session.IpAddress);
        Assert.Equal(session.Id, _cookies.Session?.Id);
        Assert.Equal(Now, _identity.LastLoginRecordedAt);
        Assert.Equal(new(account.Id, session.Id, session.ExpiresAtUtc), response);
    }

    private sealed class FakeIdentityService : IIdentityService
    {
        public CredentialCheckResult CredentialResult { get; set; } = new(CredentialCheckStatus.Invalid, null);

        public DateTimeOffset? LastLoginRecordedAt { get; private set; }

        public Task<CredentialCheckResult> CheckCredentialsAsync(string email, string password, CancellationToken cancellationToken) =>
            Task.FromResult(CredentialResult);

        public Task RecordLoginAsync(Guid userId, DateTimeOffset loginAtUtc, CancellationToken cancellationToken)
        {
            LastLoginRecordedAt = loginAtUtc;
            return Task.CompletedTask;
        }

        public Task<UserAccount?> FindByIdAsync(Guid userId, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<UserAccount?> FindByEmailAsync(string email, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<PagedResult<UserAccount>> ListUsersAsync(string? search, PageRequest page, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<IReadOnlyList<string>> GetRolesAsync(Guid userId, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<IdentityOperationResult> ValidatePasswordAsync(string password, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<(IdentityOperationResult Result, Guid UserId)> CreateUserAsync(NewUserAccount user, string password, string role, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<string> GenerateEmailVerificationTokenAsync(Guid userId, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<IdentityOperationResult> ConfirmEmailAsync(Guid userId, string token, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<string> GeneratePasswordResetTokenAsync(Guid userId, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<IdentityOperationResult> ResetPasswordAsync(Guid userId, string token, string newPassword, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<IdentityOperationResult> ChangePasswordAsync(Guid userId, string currentPassword, string newPassword, CancellationToken cancellationToken) => throw new NotSupportedException();
    }

    private sealed class FakeSessionRepository : ISessionRepository
    {
        public List<UserSession> Added { get; } = [];

        public Task AddAsync(UserSession session, CancellationToken cancellationToken)
        {
            Added.Add(session);
            return Task.CompletedTask;
        }

        public Task<UserSession?> GetAsync(Guid sessionId, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<bool> IsActiveAsync(Guid sessionId, Guid userId, DateTimeOffset nowUtc, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<IReadOnlyList<UserSession>> ListActiveAsync(Guid userId, DateTimeOffset nowUtc, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<int> RevokeAllAsync(Guid userId, SessionRevocationReason reason, DateTimeOffset nowUtc, Guid? exceptSessionId, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task SaveChangesAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private sealed class FakeCookieService : IAuthenticationCookieService
    {
        public UserSession? Session { get; private set; }

        public bool SignedIn => Session is not null;

        public Task SignInAsync(Guid userId, UserSession session, CancellationToken cancellationToken)
        {
            Session = session;
            return Task.CompletedTask;
        }

        public Task SignOutAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }
}
