using ReusableAuth.Domain.Entities;
using ReusableAuth.Domain.Enums;

namespace ReusableAuth.UnitTests.Domain;

public sealed class UserSessionTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 13, 12, 0, 0, TimeSpan.Zero);
    private static readonly Guid UserId = Guid.NewGuid();

    private static UserSession NewSession(TimeSpan? lifetime = null) =>
        UserSession.Start(UserId, Now, lifetime ?? TimeSpan.FromHours(1), isPersistent: false, "203.0.113.7", "Browser/1.0");

    [Fact]
    public void Start_SetsTimesAndIdentity()
    {
        var session = NewSession();

        Assert.NotEqual(Guid.Empty, session.Id);
        Assert.Equal(UserId, session.UserId);
        Assert.Equal(Now, session.CreatedAtUtc);
        Assert.Equal(Now, session.LastSeenAtUtc);
        Assert.Equal(Now.AddHours(1), session.ExpiresAtUtc);
        Assert.True(session.IsActive(Now));
        Assert.False(session.IsRevoked);
    }

    [Fact]
    public void Start_RejectsMissingUserAndNonPositiveLifetime()
    {
        Assert.Throws<ArgumentException>(() => UserSession.Start(Guid.Empty, Now, TimeSpan.FromHours(1), false, null, null));
        Assert.Throws<ArgumentOutOfRangeException>(() => UserSession.Start(UserId, Now, TimeSpan.Zero, false, null, null));
    }

    [Fact]
    public void Start_TruncatesLongClientDetails()
    {
        var session = UserSession.Start(UserId, Now, TimeSpan.FromHours(1), false, null, new string('a', 2000));

        Assert.Equal(UserSession.UserAgentMaxLength, session.UserAgent!.Length);
        Assert.Null(session.IpAddress);
    }

    [Fact]
    public void IsActive_IsFalseFromExpiry()
    {
        var session = NewSession();

        Assert.True(session.IsActive(session.ExpiresAtUtc.AddTicks(-1)));
        Assert.False(session.IsActive(session.ExpiresAtUtc));
    }

    [Fact]
    public void Revoke_EndsSessionAndKeepsFirstReason()
    {
        var session = NewSession();

        session.Revoke(SessionRevocationReason.Logout, Now.AddMinutes(1));
        session.Revoke(SessionRevocationReason.PasswordReset, Now.AddMinutes(2));

        Assert.False(session.IsActive(Now.AddMinutes(3)));
        Assert.Equal(SessionRevocationReason.Logout, session.RevocationReason);
        Assert.Equal(Now.AddMinutes(1), session.RevokedAtUtc);
    }

    [Fact]
    public void Touch_UpdatesAtMostOncePerRefreshInterval()
    {
        var session = NewSession();

        Assert.False(session.Touch(Now.AddMinutes(1)));
        Assert.True(session.Touch(Now.Add(UserSession.ActivityRefreshInterval)));
        Assert.Equal(Now.Add(UserSession.ActivityRefreshInterval), session.LastSeenAtUtc);
    }

    [Fact]
    public void Touch_DoesNothingOnRevokedSession()
    {
        var session = NewSession();
        session.Revoke(SessionRevocationReason.Logout, Now);

        Assert.False(session.Touch(Now.AddMinutes(30)));
    }
}
