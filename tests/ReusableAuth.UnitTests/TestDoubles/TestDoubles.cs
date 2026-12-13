using ReusableAuth.Application.Common.Exceptions;
using ReusableAuth.Application.Common.Interfaces;

namespace ReusableAuth.UnitTests.TestDoubles;

internal sealed class FixedTimeProvider(DateTimeOffset now) : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => now;
}

internal sealed class FakeRequestContext : IRequestContext
{
    public Guid? UserId { get; init; }

    public Guid? SessionId { get; init; }

    public string? IpAddress { get; init; }

    public string? UserAgent { get; init; }

    public Guid RequireUserId() => UserId ?? throw new UnauthorizedException();
}
