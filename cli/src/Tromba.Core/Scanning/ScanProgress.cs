namespace Tromba.Scanning;

public enum ScanStage { Discovery, Inventory, Advisories, Enrichment, Analysis, Rendering }

/// <summary>One snapshot per scan. Advisory work counts coordinate/provider pairs attempted, including cache hits.</summary>
public sealed record ScanProgress(ScanStage Stage, string Activity, DateTimeOffset UpdatedAt,
    int Processed = 0, int Total = 0, int CacheHits = 0, int Retries = 0, int RateLimits = 0);

// Providers may complete batches concurrently. Publish in order without sharing mutable state with the UI.
internal sealed class ScanProgressTracker(Func<DateTimeOffset> clock, Action<ScanProgress> publish)
{
    private readonly Lock _sync = new();
    private ScanProgress _state = new(ScanStage.Discovery, "Reading configuration", clock());

    public void Stage(ScanStage stage, string activity, int processed = 0, int total = 0, int? hits = null)
    {
        lock (_sync)
        {
            Send(_state with { Stage = stage, Activity = activity, Processed = processed, Total = total, CacheHits = hits ?? _state.CacheHits });
        }
    }

    public void Batch(int count, int hits)
    {
        lock (_sync)
        {
            Send(_state with { Processed = Math.Min(_state.Total, _state.Processed + count), CacheHits = _state.CacheHits + hits });
        }
    }

    public void Retry(bool rateLimited)
    {
        lock (_sync)
        {
            Send(_state with { Retries = _state.Retries + 1, RateLimits = _state.RateLimits + (rateLimited ? 1 : 0) });
        }
    }

    private void Send(ScanProgress next) => publish(_state = next with { UpdatedAt = clock() });
}
