using k8s;
using Microsoft.AspNetCore.HostFiltering;
using TrombaOperator;

var builder = WebApplication.CreateBuilder(args);

// Only the read-only Compose process accepts connections through Docker port publishing.
var compose = builder.Configuration["OPERATOR_MODE"] switch
{
    "Compose" => true,
    null or "Kubernetes" => false,
    _ => throw new InvalidOperationException("Unknown OPERATOR_MODE.")
};
builder.WebHost.ConfigureKestrel(options =>
{
    options.Configure(); // Replaces the settings in Kestrel__Endpoints__*, which could add an address.
    if (compose) options.ListenAnyIP(8080);
    else options.ListenLocalhost(8080);
});

// A web page in the owner's browser can point its own name at 127.0.0.1. Its requests carry that name.
builder.Services.Configure<HostFilteringOptions>(options =>
{
    options.AllowedHosts = ["localhost", "127.0.0.1"];
    options.AllowEmptyHosts = false;
});

builder.Services.AddOpenApi();
builder.Services.AddHttpClient<UsageReader>(client =>
{
    client.Timeout = TimeSpan.FromSeconds(3);
    client.MaxResponseContentBufferSize = 4096;
}).ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler
{
    AllowAutoRedirect = false, UseCookies = false, UseProxy = false
}).RedactLoggedHeaders(["X-Quota-Key"]);
builder.Services.AddProblemDetails();
builder.Services.AddSingleton(TimeProvider.System);
if (compose)
{
    if (builder.Configuration["POLICY_FOLDER"] is { Length: > 0 } directory && builder.Configuration["OPERATOR_ACCESS"] is "Managed" or "LocalPassword")
        builder.Services.AddSingleton(sp => new LocalPolicy(directory, sp.GetRequiredService<FleetBudget>()));
    builder.Services.AddHttpClient<ComposePortal>(client => client.Timeout = TimeSpan.FromSeconds(3))
        .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler
        {
            AllowAutoRedirect = false, UseProxy = false, UseCookies = false
        });
}
else
{
    RegisterCluster(builder);
}

static void RegisterCluster(WebApplicationBuilder builder)
{
    // Only the cluster it runs in: a kubeconfig could name another one.
    builder.Services.AddSingleton<IKubernetes>(_ => new Kubernetes(KubernetesClientConfiguration.InClusterConfig()));
    builder.Services.AddSingleton<ICluster, KubernetesCluster>();
    var portal = new PortalRelease(builder.Configuration["PORTAL_VERSION"] ?? "unknown", Path.Combine(AppContext.BaseDirectory, "tromba-portal.tgz"));
    builder.Services.AddSingleton(portal);
    builder.Services.AddSingleton(services => ActivatorUtilities.CreateInstance<CompanyReader>(services, portal.Version));
    if (ManagementSettings.From(builder.Configuration) is { } management)
    {
        builder.Services.AddSingleton(management);
        builder.Services.AddSingleton<IHistory, PostgresHistory>();
        builder.Services.AddSingleton<ICompanyDatabases, CompanyDatabases>();
        builder.Services.AddSingleton<IHelm, HelmCli>();
        builder.Services.AddSingleton(new BackupStore(management.BackupFolder, TimeProvider.System));
        builder.Services.AddSingleton<CompanyManager>();
        builder.Services.AddSingleton<IRolloutStore>(sp => (IRolloutStore)sp.GetRequiredService<IHistory>());
        builder.Services.AddSingleton<RolloutPlanner>();
        builder.Services.AddHostedService<ManagementStart>();
    }
}

var localPassword = builder.Configuration["OPERATOR_ACCESS"] == "LocalPassword";
if (builder.Configuration.GetValue<bool>("OPERATOR_SANDBOX"))
{
    if (!compose || !localPassword || !builder.Environment.IsDevelopment())
        throw new InvalidOperationException("Sandbox requires Compose Development with LocalPassword.");
    builder.Services.AddSingleton<DeveloperSandbox>();
}
var access = localPassword ? LocalPassword.Register(builder) : AccessSettings.Read(builder.Configuration);
if (access != null && !localPassword) OperatorAccess.Register(builder.Services, access);
if (access != null)
{
    builder.Services.AddHttpClient<ISubscriptionSource, StripeReader>(client =>
    {
        client.Timeout = TimeSpan.FromSeconds(10);
        client.MaxResponseContentBufferSize = 1024 * 1024;
    }).ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
    {
        AllowAutoRedirect = false, UseCookies = false, PooledConnectionLifetime = TimeSpan.FromMinutes(5)
    }).RedactLoggedHeaders(["Authorization"]).RemoveAllLoggers();
    builder.Services.AddSingleton<Subscriptions>();
}
if (builder.Configuration["REGIONAL_SETTINGS"] is { } regionalJson)
{
    if (compose || access == null || ManagementSettings.From(builder.Configuration) == null)
        throw new InvalidOperationException("Regional settings require managed Kubernetes access and company management.");
    builder.Services.AddSingleton(RegionalSettings.Parse(regionalJson));
    builder.Services.AddSingleton<RegionExchange>();
}
var app = builder.Build();

app.Use((context, next) =>
{
    var headers = context.Response.Headers;
    headers.ContentSecurityPolicy = "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'";
    headers.XContentTypeOptions = "nosniff";
    headers["Referrer-Policy"] = "no-referrer";
    return next();
});
app.UseExceptionHandler();
app.UseStatusCodePages();
app.UseRouting();
if (localPassword)
{
    app.UseAuthentication();
    app.Use(async (context, next) =>
    {
        if (context.Request.Path != "/healthz" && $"http://{context.Request.Host}" != access!.Origin)
        {
            context.Response.StatusCode = 400;
            return;
        }
        await next();
    });
}
else if (access != null)
{
    // The private TLS proxy forwards only this origin. Never trust client forwarding headers.
    var external = new Uri(access.Origin);
    app.Use((ctx, next) =>
    {
        ctx.Request.Scheme = external.Scheme;
        ctx.Request.Host = new HostString(external.Authority);
        return next();
    });
    app.UseAuthentication();
}
// Another web page that the owner has open can send requests to the forwarded port, but not with this Origin.
app.Use(async (context, next) =>
{
    var request = context.Request;
    var expected = access?.Origin ?? $"http://{request.Host}";
    if (!HttpMethods.IsGet(request.Method) && !HttpMethods.IsHead(request.Method) && request.Headers.Origin != expected)
    {
        var recorded = access == null || await OperatorAccess.Audit(context, "Origin", "denied");
        await Results.Problem("Changes are accepted only from the page of this tool.", statusCode: recorded ? 403 : 503).ExecuteAsync(context);
    }
    else
        await next();
});
app.UseDefaultFiles();
app.UseStaticFiles();

if (access != null) app.Use(OperatorAccess.Guard);
else app.MapOpenApi();
OperatorAccess.Map(app, access != null, localPassword);
app.MapPolicy();
app.MapSubscriptions();
app.MapRegions();
app.MapSandbox();
app.MapGet("/healthz", () => Results.Ok()).WithMetadata(new OperatorAccess.PublicRoute()).ExcludeFromDescription();
if (compose)
    app.MapGet("/api/companies", async (ComposePortal portal, HttpContext ctx, CancellationToken ct) =>
        CompanyEndpoints.FilterBudgets(await portal.ReadAsync(ct, OperatorAccess.Allowed(ctx.User, "GetOperations")), ctx.User))
        .WithName("GetCompanies").ProducesProblem(500);
else
    app.MapCompanies();

app.Run();

public partial class Program;
