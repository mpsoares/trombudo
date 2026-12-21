using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Governance;

/// <summary>A decision at an instant, retained across policy edits and reopenings.</summary>
public sealed class SlaCheckpoint
{
    public long Id { get; set; }
    public Guid FindingId { get; set; }
    public Finding Finding { get; set; } = null!;
    public DateTimeOffset At { get; set; }
    public FindingSeverity Severity { get; set; }
    public bool IsKev { get; set; }
    public DateTimeOffset? PauseUntil { get; set; }
    public DateTimeOffset? ResolvedAt { get; set; }
    public string? Excluded { get; set; }
    public SlaClock Clock { get; set; } = null!;

    // Expiration is deterministic even when a worker is offline. An earlier rejection
    // or an extension is represented by another checkpoint.
    public SlaClock AtTime(DateTimeOffset at) =>
        Clock.PausedAt.HasValue && PauseUntil is { } end && end <= at ? Clock.Resume(end) : Clock;
}

internal sealed class SlaCheckpointConfiguration : IEntityTypeConfiguration<SlaCheckpoint>
{
    public void Configure(EntityTypeBuilder<SlaCheckpoint> builder)
    {
        builder.ToTable("sla_checkpoints");
        builder.HasKey(c => c.Id);
        builder.HasOne(c => c.Finding).WithMany().HasForeignKey(c => c.FindingId).OnDelete(DeleteBehavior.Cascade);
        builder.HasIndex(c => new { c.FindingId, c.At, c.Id });
        builder.HasIndex(c => c.ResolvedAt);
        builder.Property(c => c.Severity).HasConversion<string>().HasMaxLength(32);
        builder.Property(c => c.Excluded).HasMaxLength(32);
        builder.Property(c => c.Clock).HasColumnType("jsonb").HasConversion(
            clock => JsonSerializer.Serialize(clock, JsonSerializerOptions.Default),
            json => JsonSerializer.Deserialize<SlaClock>(json, JsonSerializerOptions.Default)!);
    }
}
