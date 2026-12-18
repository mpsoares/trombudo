using TrombaPortal.Infrastructure.Governance;
using System.Security.Claims;
using System.Text.Json.Serialization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using TrombaPortal.Api;
using TrombaPortal.Api.Auth;
using TrombaPortal.Modules.Integrations.Services;
using TrombaPortal.Infrastructure;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Governance;
using TrombaPortal.Modules.Ingestion;
using TrombaPortal.Modules.Integrations;
using TrombaPortal.Modules.Scanning;

var builder = WebApplication.CreateBuilder(args);

builder.Services.ConfigureHttpJsonOptions(options =>
{
    options.SerializerOptions.Converters.Add(new JsonStringEnumConverter());
});

builder.Services.AddProblemDetails();
builder.Services.AddRequestDecompression();
builder.Services.AddOpenApi("v1");

var allowedOrigins = builder.Configuration.GetSection("Cors:AllowedOrigins").Get<string[]>() ?? [];
builder.Services.AddCors(options =>
{
    options.AddDefaultPolicy(policy =>
    {
        if (allowedOrigins.Length > 0)
        {
            policy.WithOrigins(allowedOrigins)
                .AllowAnyHeader()
                .AllowAnyMethod();
        }
    });
});

builder.Services.AddTrombaAuth(builder.Configuration, builder.Environment);

builder.Services.AddInfrastructure(builder.Configuration);
builder.Services.AddIngestionModule();
builder.Services.AddGovernanceModule();
builder.Services.AddScanningModule(builder.Configuration);
builder.Services.AddIntegrationsModule(builder.Configuration);

builder.Services.AddSingleton<PortalJobs>();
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
    var exists = await db.ApiKeys.AnyAsync(k => k.KeyHash == hash);
    if (!exists)
    {
        db.ApiKeys.Add(new ApiKey
        {
            Id = Guid.NewGuid(),
            Name = "bootstrap-uat-key",
            KeyPrefix = bootstrapApiKey[..Math.Min(12, bootstrapApiKey.Length)],
            KeyHash = hash,
            CreatedBy = "system:bootstrap",
            CreatedAt = DateTimeOffset.UtcNow
        });
        await db.SaveChangesAsync();
    }
}

app.UseExceptionHandler();
app.UseStatusCodePages();
app.UseRequestDecompression();
app.UseCors();
app.UseAuthentication();
app.UseAuthorization();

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

app.MapGet("/api/v1/auth/me", (ClaimsPrincipal user, IOptions<AuthOptions> authOptions, IHostEnvironment env) =>
{
    var name = user.Identity?.Name ?? user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown";
    var roles = user.FindAll(ClaimTypes.Role)
        .Concat(user.FindAll("roles"))
        .Select(c => c.Value)
        .Distinct(StringComparer.OrdinalIgnoreCase)
        .ToArray();
    var authScheme = user.FindFirstValue(AuthClaimTypes.AuthScheme)
        ?? user.Identity?.AuthenticationType
        ?? "Unknown";

    return Results.Ok(new CurrentUserResponse(
        User: name,
        Roles: roles,
        AuthScheme: authScheme,
        DevAuthEnabled: env.IsDevelopment() && authOptions.Value.EnableDevAuth));
})
.RequireAuthorization(AuthPolicies.RequireDev)
.WithName("GetCurrentUser")
.WithTags("Auth")
.Produces<CurrentUserResponse>(StatusCodes.Status200OK)
.ProducesProblem(StatusCodes.Status401Unauthorized)
.ProducesProblem(StatusCodes.Status403Forbidden);

app.MapApiKeyEndpoints();
app.MapIngestionEndpoints();
app.MapGovernanceEndpoints();
app.MapScanningEndpoints();
app.MapIntegrationsEndpoints();
PortalJobs.Map(app);

app.Run();

public sealed record HealthResponse(string Status, string Database);

public sealed record CurrentUserResponse(
    string User,
    IReadOnlyList<string> Roles,
    string AuthScheme,
    bool DevAuthEnabled);

public partial class Program;
