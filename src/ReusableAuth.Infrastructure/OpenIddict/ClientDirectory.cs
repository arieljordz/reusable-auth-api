using System.Collections.Frozen;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using OpenIddict.Abstractions;
using OpenIddict.EntityFrameworkCore.Models;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Domain.Enums;
using ReusableAuth.Infrastructure.Persistence.Context;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace ReusableAuth.Infrastructure.OpenIddict;

internal sealed class ClientDirectory(
    IOpenIddictApplicationManager applications,
    ApplicationDbContext db,
    IMemoryCache cache) : IClientDirectory
{
    private const string OriginsCacheKey = "reusableauth:client-browser-origins";

    /// <summary>
    /// Changes made on this instance apply at once; other instances of the API pick them up when their copy expires.
    /// </summary>
    private static readonly TimeSpan OriginsLifetime = TimeSpan.FromMinutes(1);

    public async Task<bool> ExistsAsync(string clientId, CancellationToken cancellationToken) =>
        await applications.FindByClientIdAsync(clientId, cancellationToken) is not null;

    public async Task<IReadOnlySet<string>> GetBrowserOriginsAsync(CancellationToken cancellationToken) =>
        await cache.GetOrCreateAsync(OriginsCacheKey, async entry =>
        {
            entry.AbsoluteExpirationRelativeToNow = OriginsLifetime;
            return await LoadOriginsAsync(cancellationToken);
        }) ?? FrozenSet<string>.Empty;

    public void InvalidateOrigins() => cache.Remove(OriginsCacheKey);

    private async Task<IReadOnlySet<string>> LoadOriginsAsync(CancellationToken cancellationToken)
    {
        var publicClients = await db.Set<OpenIddictEntityFrameworkCoreApplication<Guid>>()
            .AsNoTracking()
            .Where(application => application.ClientType == ClientTypes.Public)
            .ToListAsync(cancellationToken);

        var origins = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var application in publicClients)
        {
            if (ClientProperties.GetStatus(await applications.GetPropertiesAsync(application, cancellationToken)) != ClientStatus.Active)
            {
                continue;
            }

            foreach (var redirectUri in await applications.GetRedirectUrisAsync(application, cancellationToken))
            {
                // Web redirect URIs only; private-use schemes of mobile apps have no browser origin.
                if (Uri.TryCreate(redirectUri, UriKind.Absolute, out var uri)
                    && (uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback)))
                {
                    origins.Add(uri.GetLeftPart(UriPartial.Authority));
                }
            }
        }

        return origins.ToFrozenSet(StringComparer.OrdinalIgnoreCase);
    }
}
