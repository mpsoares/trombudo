using System.Threading.Channels;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Modules.Scanning.Reviews;

internal sealed record AiReviewWorkItem(Guid ReviewId, Guid ProjectId, string PullRequestKey, AiReviewSettings Settings,
    bool StoreContent, ReviewPrompt Prompt, string? TraceParent);

// The portal runs a single replica. Admission, settings changes and final writes share a short critical
// section. No network calls to providers take place under it. A reservation lasts until the ledger commits.
internal sealed class ReviewQueue(AiReviewOptions options)
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Dictionary<Guid, (Guid ProjectId, long Tokens)> _reservations = [];
    private readonly Channel<AiReviewWorkItem> _channel =
        Channel.CreateBounded<AiReviewWorkItem>(Math.Max(1, options.QueueCapacity));

    public async Task<IDisposable> EnterAsync(CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        return new Lease(_gate);
    }

    private sealed class Lease(SemaphoreSlim gate) : IDisposable
    {
        public void Dispose() => gate.Release();
    }

    public bool Full => _channel.Reader.Count >= Math.Max(1, options.QueueCapacity);
    public long Reserved(Guid? project = null) =>
        _reservations.Values.Where(x => project == null || x.ProjectId == project).Sum(x => x.Tokens);
    public void Release(Guid id) => _reservations.Remove(id);
    public void Submit(AiReviewWorkItem item, long tokens)
    {
        _reservations.Add(item.ReviewId, (item.ProjectId, tokens));
        // Only the gate holder can write and the reader can only free space since the Full check.
        if (!_channel.Writer.TryWrite(item)) throw new InvalidOperationException("Review queue capacity changed.");
    }

    public ValueTask<AiReviewWorkItem> ReadAsync(CancellationToken ct) => _channel.Reader.ReadAsync(ct);
}
