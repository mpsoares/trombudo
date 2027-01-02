using TrombaPortal.Infrastructure.Governance;
using System.Text.Json.Serialization;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Api;
using TrombaPortal.Api.Auth;
using TrombaPortal.Api.Observability;
using TrombaPortal.Modules.Integrations.Contracts;
using TrombaPortal.Modules.Integrations.Services;
using TrombaPortal.Infrastructure;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Governance;
using TrombaPortal.Modules.Ingestion;
using TrombaPortal.Modules.Ingestion.Reporting;
using TrombaPortal.Modules.Ingestion.Sbom;
using TrombaPortal.Modules.Integrations;
using TrombaPortal.Modules.Scanning;
using TrombaPortal.Modules.Scanning.Services.Watchlist;

var builder = WebApplication.CreateBuilder(args);

builder.AddTrombaObservability();

builder.Services.ConfigureHttpJsonOptions(options =>
{
    options.SerializerOptions.Converters.Add(new JsonStringEnumConverter());
});

builder.Services.AddProblemDetails(options => options.CustomizeProblemDetails = context =>
{
    if (UnstorableText.IsCauseOf(context.Exception)) context.ProblemDetails.Detail = UnstorableText.Detail;
});
builder.Services.AddRequestDecompression();
builder.Services.AddOpenApi("v1");

var allowedOrigins = builder.Configuration.GetSection("Cors:AllowedOrigins").Get<string[]>() ?? [];
builder.Services.AddCors(options =>
{
    options.AddDefaultPolicy(policy =>
    {
        if (allowedOrigins.Length > 0)
        {
            // Credentials: the SPA served from another port (Vite dev) sends the session cookie. Origins are explicit, never "*".
            policy.WithOrigins(allowedOrigins)
                .AllowAnyHeader()
                .AllowAnyMethod()
                .AllowCredentials();
        }
    });
});

builder.Services.AddTrombaAuth(builder.Configuration, builder.Environment);

builder.Services.AddInfrastructure(builder.Configuration);
builder.Services.AddIngestionModule(builder.Configuration);
builder.Services.AddGovernanceModule();
builder.Services.AddScanningModule(builder.Configuration);
builder.Services.AddIntegrationsModule(builder.Configuration);
// These need sign-in and e-mail, so neither of them registers them.
builder.Services.AddScoped<PasswordLinkService>();
builder.Services.AddScoped<IUserEmailSender>(p => p.GetRequiredService<PasswordLinkService>());
builder.Services.AddScoped<ReviewEmails>();
builder.Services.AddScoped<IUserEmailSender>(p => p.GetRequiredService<ReviewEmails>());

builder.Services.AddSingleton<AiSpend>();
builder.Services.AddSingleton<IAiSpend>(sp => sp.GetRequiredService<AiSpend>());
builder.Services.AddSingleton<InstallationPolicy>();
builder.Services.AddSingleton<IResourcePolicy>(sp => sp.GetRequiredService<InstallationPolicy>());
builder.Services.AddSingleton<IRegionalSettings>(sp => sp.GetRequiredService<InstallationPolicy>());
builder.Services.AddSingleton<IModuleAccess>(sp => sp.GetRequiredService<InstallationPolicy>());
builder.Services.AddSingleton<PortalJobs>();
builder.Services.AddSingleton<IReportGenerationNotifier>(sp => sp.GetRequiredService<PortalJobs>());
builder.Services.AddSingleton<IActiveScanNotifier>(sp => sp.GetRequiredService<PortalJobs>());
builder.Services.AddSingleton<ILicenseEvaluationNotifier>(sp => sp.GetRequiredService<PortalJobs>());
builder.Services.AddSingleton<TrombaPortal.Infrastructure.PackageScoring.IPackageScoreNotifier>(sp => sp.GetRequiredService<PortalJobs>());
builder.Services.AddSingleton<IWatchlistSyncNotifier>(sp => sp.GetRequiredService<PortalJobs>());
builder.Services.AddHostedService<PortalWorker>();

var app = builder.Build();

if (builder.Configuration.GetValue<bool>("Database:AutoMigrate"))
{
    using var scope = app.Services.CreateScope();
    var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
    await db.Database.MigrateAsync();
    await JobRunner.InitializeAsync(db, CancellationToken.None);
    await scope.ServiceProvider.GetRequiredService<AzureDevOpsCredentials>().ProtectExistingAsync(db, CancellationToken.None);
    await SlaRecorder.SaveAsync(db, DateTimeOffset.UtcNow, CancellationToken.None, initialize: true);
}

// The bootstrap key is a known, global, non-expiring pipeline key for local UAT. It is only honoured in Development.
var bootstrapApiKey = builder.Configuration["Auth:BootstrapApiKey"]?.Trim();
if (!string.IsNullOrWhiteSpace(bootstrapApiKey) && !app.Environment.IsDevelopment())
{
    app.Logger.LogWarning("Auth:BootstrapApiKey is set but ignored because the environment is {Environment}, not Development.", app.Environment.EnvironmentName);
    bootstrapApiKey = null;
}

if (!string.IsNullOrWhiteSpace(bootstrapApiKey))
{
    using var scope = app.Services.CreateScope();
    var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
    var hash = ApiKeyHasher.Hash(bootstrapApiKey);
    const string createdBy = "system:bootstrap";
    // The key is added only once. A rotation replaces its hash, and adding it again would bring the old secret back.
    var exists = await db.ApiKeys.AnyAsync(k => k.KeyHash == hash);
    if (!exists && await db.ApiKeys.AnyAsync(k => k.CreatedBy == createdBy))
    {
        app.Logger.LogWarning("Auth:BootstrapApiKey is ignored because a bootstrap key was added before and now has another secret. Use that one, or create a key in the Admin Console.");
    }
    else if (!exists)
    {
        db.ApiKeys.Add(new ApiKey
        {
            Id = Guid.NewGuid(),
            Name = "bootstrap-uat-key",
            KeyPrefix = bootstrapApiKey[..Math.Min(12, bootstrapApiKey.Length)],
            KeyHash = hash,
            CreatedBy = createdBy,
            CreatedAt = DateTimeOffset.UtcNow
        });
        await db.SaveChangesAsync();
    }
}

await LocalUserBootstrapper.RunAsync(app.Services, CancellationToken.None);

app.UseExceptionHandler(new ExceptionHandlerOptions
{
    StatusCodeSelector = ex => UnstorableText.IsCauseOf(ex) ? StatusCodes.Status400BadRequest : StatusCodes.Status500InternalServerError
});
app.UseStatusCodePages();
app.UseTrombaObservabilityMiddleware();
app.UseRequestDecompression();
app.UseCors();
app.UseAuthentication();
app.UseMiddleware<SessionCsrfMiddleware>();
app.UseAuthorization();
app.Use(ModuleAccess.Enforce);
app.Use(async (context, next) =>
{
    try { await next(context); }
    catch (QuotaExceededException ex) when (!context.Response.HasStarted)
    {
        await Results.Problem(statusCode: 429, title: "Resource quota exceeded", detail: ex.Message).ExecuteAsync(context);
    }
});
app.MapResourceUsage();

app.MapOpenApi("/openapi/{documentName}.json");

if (app.Environment.IsDevelopment())
{
    app.UseSwaggerUI(options =>
    {
        options.SwaggerEndpoint("/openapi/v1.json", "Tromba Portal API v1");
    });
}

app.MapGet("/health", async (TrombaDbContext db, CancellationToken ct) =>
{
    var dbConnected = await db.Database.CanConnectAsync(ct);
    return dbConnected
        ? Results.Ok(new HealthResponse("Healthy", "Connected"))
        : Results.Problem(
            title: "Database unavailable",
            statusCode: StatusCodes.Status503ServiceUnavailable);
})
.WithName("GetHealth")
.WithTags("System")
.Produces<HealthResponse>(StatusCodes.Status200OK)
.ProducesProblem(StatusCodes.Status503ServiceUnavailable);

app.MapGet("/api/v1/admin/ai-costs", (AiSpend spend) => spend.History())
    .WithName("GetAiCosts").RequireAuthorization(AuthPolicies.RequireAdmin);
app.MapDiagnosticsEndpoints();
app.MapAboutEndpoints();
app.MapAuthEndpoints();
app.MapUserPatEndpoints();
app.MapAdminUserEndpoints();
app.MapApiKeyEndpoints();
app.MapIngestionEndpoints();
app.MapGovernanceEndpoints();
app.MapScanningEndpoints();
app.MapIntegrationsEndpoints();
if (app.Services.GetRequiredService<EmailSettings>().State == EmailState.Invalid)
    app.Logger.LogWarning("The Email settings are incomplete or not allowed, so no e-mail is sent. See docs/email.md.");
PortalJobs.Map(app);

app.Run();

public sealed record HealthResponse(string Status, string Database);

public partial class Program;
