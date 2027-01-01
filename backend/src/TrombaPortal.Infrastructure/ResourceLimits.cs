namespace TrombaPortal.Infrastructure;

public sealed record ResourceLimits(int? Projects = null, int? ActiveUsers = null, int? Integrations = null,
    int? MonthlyUploads = null, int? ConcurrentUploads = null, int? ActiveScanMinutes = null, int? RetentionDays = null,
    int? BackendCpuMillicores = null, int? BackendMemoryMiB = null)
{
    public bool Valid() => BackendCpuMillicores is null or > 0 && BackendMemoryMiB is null or > 0 &&
        Projects is null or >= 0 && ActiveUsers is null or > 0 && Integrations is null or >= 0 &&
        MonthlyUploads is null or >= 0 && ConcurrentUploads is null or > 0 and <= 256 &&
        ActiveScanMinutes is null or > 0 and <= 43200 && RetentionDays is null or > 0 and <= 3650;
}

public sealed record ResourceUsage(string Installation, string Month, int Projects, int ActiveUsers,
    int Integrations, long MonthlyUploads, long RejectedSinceStart);

public interface IResourcePolicy
{
    bool Managed { get; }
    ResourceLimits? Limits { get; }
    void Reject(string resource);
}

public sealed class QuotaExceededException(string resource) : Exception($"Tenant limit reached for {resource}.");
