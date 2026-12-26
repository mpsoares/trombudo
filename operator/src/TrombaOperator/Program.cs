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
builder.Services.AddSingleton(services => ActivatorUtilities.CreateInstance<CompanyReader>(services,
    builder.Configuration["PORTAL_VERSION"] ?? "unknown"));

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
app.UseDefaultFiles();
app.UseStaticFiles();

app.MapOpenApi();
app.MapGet("/healthz", () => Results.Ok()).ExcludeFromDescription();
app.MapGet("/api/companies", (CompanyReader companies, CancellationToken ct) => companies.ListAsync(ct))
    .WithName("GetCompanies").Produces<CompaniesResponse>().ProducesProblem(500);

app.Run();

public partial class Program;
