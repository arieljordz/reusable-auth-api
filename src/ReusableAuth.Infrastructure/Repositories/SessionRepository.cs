using Microsoft.EntityFrameworkCore;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Domain.Entities;
using ReusableAuth.Domain.Enums;
using ReusableAuth.Infrastructure.Persistence.Context;

namespace ReusableAuth.Infrastructure.Repositories;

internal sealed class SessionRepository(ApplicationDbContext dbContext) : ISessionRepository
{
    public async Task AddAsync(UserSession session, CancellationToken cancellationToken)
    {
        dbContext.UserSessions.Add(session);
        await dbContext.SaveChangesAsync(cancellationToken);
    }

    public Task<UserSession?> GetAsync(Guid sessionId, CancellationToken cancellationToken) =>
        dbContext.UserSessions.FirstOrDefaultAsync(s => s.Id == sessionId, cancellationToken);

    public Task<bool> IsActiveAsync(Guid sessionId, Guid userId, DateTimeOffset nowUtc, CancellationToken cancellationToken) =>
        dbContext.UserSessions.AnyAsync(
            s => s.Id == sessionId && s.UserId == userId && s.RevokedAtUtc == null && s.ExpiresAtUtc > nowUtc,
            cancellationToken);

    public async Task<IReadOnlyList<UserSession>> ListActiveAsync(
        Guid userId,
        DateTimeOffset nowUtc,
        CancellationToken cancellationToken) =>
        await dbContext.UserSessions
            .AsNoTracking()
            .Where(s => s.UserId == userId && s.RevokedAtUtc == null && s.ExpiresAtUtc > nowUtc)
            .OrderByDescending(s => s.CreatedAtUtc)
            .ToListAsync(cancellationToken);

    public Task<int> RevokeAllAsync(
        Guid userId,
        SessionRevocationReason reason,
        DateTimeOffset nowUtc,
        Guid? exceptSessionId,
        CancellationToken cancellationToken) =>
        dbContext.UserSessions
            .Where(s => s.UserId == userId && s.RevokedAtUtc == null && s.ExpiresAtUtc > nowUtc)
            .Where(s => exceptSessionId == null || s.Id != exceptSessionId)
            .ExecuteUpdateAsync(
                setters => setters
                    .SetProperty(s => s.RevokedAtUtc, nowUtc)
                    .SetProperty(s => s.RevocationReason, reason)
                    .SetProperty(s => s.UpdatedAtUtc, nowUtc),
                cancellationToken);

    public Task SaveChangesAsync(CancellationToken cancellationToken) => dbContext.SaveChangesAsync(cancellationToken);
}
