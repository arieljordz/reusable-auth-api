using Microsoft.Extensions.Caching.Distributed;
using ReusableAuth.Application.Common.Interfaces;

namespace ReusableAuth.Infrastructure.Services;

/// <summary>
/// Throttle backed by <see cref="IDistributedCache"/>. The default in-memory cache is per instance; register a shared
/// cache (for example Redis) when running several instances. Check-then-set is not atomic, so two concurrent requests
/// can both pass: acceptable for email cooldowns, which are a courtesy limit on top of IP rate limiting.
/// </summary>
internal sealed class DistributedCacheActionThrottle(IDistributedCache cache) : IActionThrottle
{
    private static readonly byte[] Marker = [1];

    public async Task<bool> TryAcquireAsync(string key, TimeSpan period, CancellationToken cancellationToken)
    {
        var cacheKey = $"throttle:{key}";
        if (await cache.GetAsync(cacheKey, cancellationToken) is not null)
        {
            return false;
        }

        await cache.SetAsync(
            cacheKey,
            Marker,
            new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = period },
            cancellationToken);
        return true;
    }
}
