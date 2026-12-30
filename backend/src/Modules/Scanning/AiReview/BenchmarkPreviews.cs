using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Primitives;

namespace TrombaPortal.Modules.Scanning.Reviews;

public sealed record BenchmarkPreview(string Text, DateTimeOffset ExpiresAt, bool Truncated);

// Process-local by design. No model text enters the database or the run detail response.
internal sealed class BenchmarkPreviews : IDisposable
{
    private readonly MemoryCache cache = new(new MemoryCacheOptions { SizeLimit = 1000 });
    private static readonly TimeSpan Lifetime = TimeSpan.FromHours(24);

    public void Capture(Guid id, string content)
    {
        var scrubbed = ReviewText.Scrub(content);
        var text = ReviewText.Cap(scrubbed, 16384);
        var preview = new BenchmarkPreview(text, DateTimeOffset.UtcNow + Lifetime, text.Length < scrubbed.Length);
        // Actively release idle entries too, even when nobody reads the cache.
        var timer = new CancellationTokenSource(Lifetime);
        cache.Set(id, preview, new MemoryCacheEntryOptions()
            .SetSize(1).SetAbsoluteExpiration(preview.ExpiresAt)
            .AddExpirationToken(new CancellationChangeToken(timer.Token))
            .RegisterPostEvictionCallback((_, _, _, state) => ((CancellationTokenSource)state!).Dispose(), timer));
    }

    public BenchmarkPreview? Get(Guid id) =>
        cache.Get<BenchmarkPreview>(id) is { } preview && preview.ExpiresAt > DateTimeOffset.UtcNow ? preview : null;

    public void Clear() => cache.Clear();
    public void Dispose() => cache.Dispose();
}
