using k8s;
using Microsoft.AspNetCore.HostFiltering;
using TrombaOperator;

var builder = WebApplication.CreateBuilder(args);

// The operator has no sign-in, so only `kubectl port-forward` may reach it. This is code and not a setting,
// so that no variable or chart value can open it to other pods.
builder.WebHost.ConfigureKestrel(options =>
{
    options.Configure(); // Replaces the settings in Kestrel__Endpoints__*, which could add an address.
    options.ListenLocalhost(8080);
});

// A web page in the owner's browser can point its own name at 127.0.0.1. Its requests carry that name.
builder.Services.Configure<HostFilteringOptions>(options =>
{
    options.AllowedHosts = ["localhost", "127.0.0.1"];
    options.AllowEmptyHosts = false;
});

builder.Services.AddOpenApi();
builder.Services.AddProblemDetails();
builder.Services.AddSingleton(TimeProvider.System);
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
    builder.Services.AddHostedService<ManagementStart>();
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
// Another web page that the owner has open can send requests to the forwarded port, but not with this Origin.
app.Use(async (context, next) =>
{
    var request = context.Request;
    if (!HttpMethods.IsGet(request.Method) && !HttpMethods.IsHead(request.Method) && request.Headers.Origin != $"http://{request.Host}")
        await Results.Problem("Changes are accepted only from the page of this tool.", statusCode: 403).ExecuteAsync(context);
    else
        await next();
});
app.UseDefaultFiles();
app.UseStaticFiles();

app.MapOpenApi();
app.MapGet("/healthz", () => Results.Ok()).ExcludeFromDescription();
app.MapCompanies();

app.Run();

public partial class Program;
