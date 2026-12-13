namespace ReusableAuth.Application.Common.Interfaces;

/// <summary>Who is calling and from where, for the current request.</summary>
public interface IRequestContext
{
    Guid? UserId { get; }

    Guid? SessionId { get; }

    string? IpAddress { get; }

    string? UserAgent { get; }

    /// <summary>The authenticated user's id; throws an unauthorized error when the request is anonymous.</summary>
    Guid RequireUserId();
}
