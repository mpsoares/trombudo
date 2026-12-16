using Microsoft.Extensions.Caching.Memory;

namespace TrombaPortal.Modules.Governance.Services;

public sealed class PolicyCache(IMemoryCache cache)
{
    public static readonly TimeSpan DefaultTtl = TimeSpan.FromSeconds(30);
    private long _version;

    public long Version => Volatile.Read(ref _version);

    public void Invalidate() => Interlocked.Increment(ref _version);

    public bool TryGet<T>(string scopeKey, out T? value)
    {
        var cacheKey = BuildKey(scopeKey);
        return cache.TryGetValue(cacheKey, out value);
    }

    public void Set<T>(string scopeKey, T value, DateTimeOffset absoluteExpiration)
    {
        var cacheKey = BuildKey(scopeKey);
        cache.Set(cacheKey, value, new MemoryCacheEntryOptions
        {
            AbsoluteExpiration = absoluteExpiration
        });
    }

    private string BuildKey(string scopeKey) => $"governance:policy:v{Version}:{scopeKey}";
}
