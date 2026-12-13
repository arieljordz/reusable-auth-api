namespace ReusableAuth.Application.Features.Sessions.DTOs;

/// <summary>An active sign-in session of the current user.</summary>
public sealed record SessionDto
{
    public Guid Id { get; init; }

    public DateTimeOffset CreatedAtUtc { get; init; }

    public DateTimeOffset LastSeenAtUtc { get; init; }

    public DateTimeOffset ExpiresAtUtc { get; init; }

    public bool IsPersistent { get; init; }

    public string? IpAddress { get; init; }

    public string? UserAgent { get; init; }

    public string? ClientId { get; init; }

    /// <summary>True for the session making this request.</summary>
    public bool IsCurrent { get; init; }
}
