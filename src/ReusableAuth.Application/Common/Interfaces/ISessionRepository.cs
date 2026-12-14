using ReusableAuth.Domain.Entities;
using ReusableAuth.Domain.Enums;

namespace ReusableAuth.Application.Common.Interfaces;

public interface ISessionRepository
{
    Task AddAsync(UserSession session, CancellationToken cancellationToken);

    /// <summary>Returns a tracked session; changes are written by <see cref="SaveChangesAsync"/>.</summary>
    Task<UserSession?> GetAsync(Guid sessionId, CancellationToken cancellationToken);

    /// <summary>True when the session exists, belongs to <paramref name="userId"/>, and is neither revoked nor expired.</summary>
    Task<bool> IsActiveAsync(Guid sessionId, Guid userId, DateTimeOffset nowUtc, CancellationToken cancellationToken);

    Task<IReadOnlyList<UserSession>> ListActiveAsync(Guid userId, DateTimeOffset nowUtc, CancellationToken cancellationToken);

    /// <summary>Revokes every active session of the user, optionally keeping one. Returns the number revoked.</summary>
    Task<int> RevokeAllAsync(
        Guid userId,
        SessionRevocationReason reason,
        DateTimeOffset nowUtc,
        Guid? exceptSessionId,
        CancellationToken cancellationToken);

    Task SaveChangesAsync(CancellationToken cancellationToken);
}
