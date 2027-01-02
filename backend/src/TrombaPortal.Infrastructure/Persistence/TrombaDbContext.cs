using System.Diagnostics;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;

namespace TrombaPortal.Infrastructure.Persistence;

public sealed class TrombaDbContext(DbContextOptions<TrombaDbContext> options, IResourcePolicy? policy = null) : DbContext(options)
{
    public DbSet<ProjectGroup> ProjectGroups => Set<ProjectGroup>();
    public Task TakeUploadSlotAsync(CancellationToken ct) => ResourceAdmission.TakeSlotAsync(this, policy, ct);
    public DbSet<Project> Projects => Set<Project>();
    public Task RecordUploadAsync(CancellationToken ct) => ResourceAdmission.RecordUploadAsync(this, policy, ct);
    public DbSet<Scan> Scans => Set<Scan>();
    public DbSet<ScanFindingList> ScanFindingLists => Set<ScanFindingList>();
    public DbSet<Package> Packages => Set<Package>();
    public DbSet<ProjectDependency> ProjectDependencies => Set<ProjectDependency>();
    public DbSet<LicenseText> LicenseTexts => Set<LicenseText>();
    public DbSet<Finding> Findings => Set<Finding>();
    public DbSet<ExploitationSignal> ExploitationSignals => Set<ExploitationSignal>();
    public DbSet<EmailContact> EmailContacts => Set<EmailContact>();
    public DbSet<CompanyProfile> CompanyProfiles => Set<CompanyProfile>();
    public DbSet<Product> Products => Set<Product>();
    public DbSet<ProductProject> ProductProjects => Set<ProductProject>();
    public DbSet<CraCase> CraCases => Set<CraCase>();
    public DbSet<CraCaseStep> CraCaseSteps => Set<CraCaseStep>();
    public DbSet<CraCaseEvent> CraCaseEvents => Set<CraCaseEvent>();
    public DbSet<Release> Releases => Set<Release>();
    public DbSet<ReleaseProject> ReleaseProjects => Set<ReleaseProject>();
    public DbSet<ReleasePackage> ReleasePackages => Set<ReleasePackage>();
    public DbSet<ReleaseFinding> ReleaseFindings => Set<ReleaseFinding>();
    public DbSet<LicensePolicy> LicensePolicies => Set<LicensePolicy>();
    public DbSet<LicenseIdentificationRule> LicenseIdentificationRules => Set<LicenseIdentificationRule>();
    public DbSet<PackageDecision> PackageDecisions => Set<PackageDecision>();
    public DbSet<Suppression> Suppressions => Set<Suppression>();
    public DbSet<AuditLog> AuditLogs => Set<AuditLog>();
    public DbSet<ApiKey> ApiKeys => Set<ApiKey>();
    public DbSet<User> Users => Set<User>();
    public DbSet<UserPersonalToken> UserPersonalTokens => Set<UserPersonalToken>();
    public DbSet<AiFixUsageLog> AiFixUsageLogs => Set<AiFixUsageLog>();
    public DbSet<PasswordLink> PasswordLinks => Set<PasswordLink>();
    public DbSet<LicenseReviewMail> LicenseReviewMails => Set<LicenseReviewMail>();
    public DbSet<OutboxMessage> OutboxMessages => Set<OutboxMessage>();
    public DbSet<ProjectTeamsIntegration> ProjectTeamsIntegrations => Set<ProjectTeamsIntegration>();
    public DbSet<ProjectAzureDevOpsIntegration> ProjectAzureDevOpsIntegrations => Set<ProjectAzureDevOpsIntegration>();
    public DbSet<IntegrationProviderSettings> IntegrationProvider => Set<IntegrationProviderSettings>();
    public DbSet<GitHubProjectBinding> GitHubProjectBindings => Set<GitHubProjectBinding>();
    public DbSet<GitHubDelivery> GitHubDeliveries => Set<GitHubDelivery>();
    public DbSet<GitHubPublicConsent> GitHubPublicConsents => Set<GitHubPublicConsent>();
    public DbSet<AdvisoryFeedSettings> AdvisoryFeedSettings => Set<AdvisoryFeedSettings>();
    public DbSet<ExecutiveDigestSettings> ExecutiveDigestSettings => Set<ExecutiveDigestSettings>();
    public DbSet<UpgradeCampaign> UpgradeCampaigns => Set<UpgradeCampaign>();
    public DbSet<ProjectBadge> ProjectBadges => Set<ProjectBadge>();
    public DbSet<WatchlistRule> WatchlistRules => Set<WatchlistRule>();
    public DbSet<WatchlistSyncState> WatchlistSyncStates => Set<WatchlistSyncState>();
    public DbSet<SystemAdvisory> SystemAdvisories => Set<SystemAdvisory>();
    public DbSet<ReportArtifact> ReportArtifacts => Set<ReportArtifact>();
    public DbSet<ReportSettings> ReportSettings => Set<ReportSettings>();
    public DbSet<PackageHealth> PackageHealth => Set<PackageHealth>();
    public DbSet<PackageHealthSettings> PackageHealthSettings => Set<PackageHealthSettings>();
    public DbSet<PackageScore> PackageScores => Set<PackageScore>();
    public DbSet<PackageScoreSettings> PackageScoreSettings => Set<PackageScoreSettings>();
    public DbSet<AdvisoryAlertSettings> AdvisoryAlertSettings => Set<AdvisoryAlertSettings>();
    public DbSet<AdvisoryAlertBatch> AdvisoryAlertBatches => Set<AdvisoryAlertBatch>();
    public DbSet<ProjectComponent> ProjectComponents => Set<ProjectComponent>();
    public DbSet<ComponentDependency> ComponentDependencies => Set<ComponentDependency>();
    public DbSet<FindingComponent> FindingComponents => Set<FindingComponent>();

    /// <summary>PostgreSQL stores a moment, and Npgsql refuses one that is not written in UTC. Clients may send any offset.</summary>
    protected override void ConfigureConventions(ModelConfigurationBuilder configurationBuilder) =>
        configurationBuilder.Properties<DateTimeOffset>().HaveConversion<UtcConverter>();

    private sealed class UtcConverter() : ValueConverter<DateTimeOffset, DateTimeOffset>(value => value.ToUniversalTime(), value => value);

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);
        modelBuilder.ApplyConfigurationsFromAssembly(typeof(TrombaDbContext).Assembly);
        modelBuilder.HasDbFunction(((Func<string?, string?, string?, string?>)EffectiveLicense.Resolve).Method).HasName("effective_license");
    }

    public override int SaveChanges(bool acceptAllChangesOnSuccess)
    {
        StampOutboxTraceParents();
        if (policy?.Managed == true && ResourceAdmission.Growth(this) != default)
            throw new InvalidOperationException("Managed resource creation requires SaveChangesAsync.");
        return base.SaveChanges(acceptAllChangesOnSuccess);
    }

    public override async Task<int> SaveChangesAsync(bool acceptAllChangesOnSuccess, CancellationToken cancellationToken = default)
    {
        StampOutboxTraceParents();
        var growth = policy?.Managed == true ? ResourceAdmission.Growth(this) : default;
        if (policy == null || growth == default)
            return await base.SaveChangesAsync(acceptAllChangesOnSuccess, cancellationToken);

        await using var owned = Database.CurrentTransaction == null
            ? await Database.BeginTransactionAsync(cancellationToken) : null;
        await ResourceAdmission.CheckAsync(this, policy, growth, cancellationToken);
        var saved = await base.SaveChangesAsync(acceptAllChangesOnSuccess, cancellationToken);
        if (owned != null) await owned.CommitAsync(cancellationToken);
        return saved;
    }

    private void StampOutboxTraceParents()
    {
        var current = Activity.Current;
        if (current is not { IdFormat: ActivityIdFormat.W3C, Id: not null })
        {
            return;
        }

        foreach (var entry in ChangeTracker.Entries<OutboxMessage>())
        {
            if (entry.State == EntityState.Added && string.IsNullOrWhiteSpace(entry.Entity.TraceParent))
            {
                entry.Entity.TraceParent = current.Id;
            }
        }
    }
}
