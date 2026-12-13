namespace ReusableAuth.Application.Features.Authentication.DTOs;

/// <summary>Result of a successful sign-in. The session itself is carried by the HttpOnly cookie, never by this body.</summary>
/// <param name="UserId">The signed-in user.</param>
/// <param name="SessionId">Id of the new session, as listed by GET /api/v1/sessions.</param>
/// <param name="ExpiresAtUtc">When the session ends.</param>
public sealed record LoginResponse(Guid UserId, Guid SessionId, DateTimeOffset ExpiresAtUtc);
