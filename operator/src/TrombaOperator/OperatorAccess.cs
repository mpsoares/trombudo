using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

namespace TrombaOperator;

public sealed record AccessSettings(string Origin, string Authority, string ClientId, string ClientSecret,
    string? Acr, string PasswordFile, string SeedFile, string AuditFolder)
{
    public static AccessSettings? Read(IConfiguration config)
    {
        if (config["OPERATOR_ACCESS"] == null && !config.GetSection("Access").Exists()) return null;
        if (config["OPERATOR_ACCESS"] != "Managed") throw new InvalidOperationException("Set OPERATOR_ACCESS=Managed.");
        string Need(string key) => config["Access:" + key] is { Length: > 0 } value ? value
            : throw new InvalidOperationException($"Missing Access:{key}.");
        var origin = new Uri(Need("Origin"));
        var authority = new Uri(Need("Authority"));
        if (origin.Scheme != "https" || authority.Scheme != "https" ||
            origin.GetLeftPart(UriPartial.Authority) != Need("Origin") || origin.UserInfo.Length != 0)
            throw new InvalidOperationException("Configure an HTTPS origin without path and an HTTPS OIDC issuer.");
        if (!Path.IsPathFullyQualified(Need("AuditFolder")) || Need("PasswordFile") == Need("SeedFile"))
            throw new InvalidOperationException("Use separate secret files and an absolute audit volume path.");
        return new(Need("Origin"), Need("Authority"), Need("ClientId"), Need("ClientSecret"),
            config["Access:Acr"], Need("PasswordFile"), Need("SeedFile"), Need("AuditFolder"));
    }

    public override string ToString() => "Managed Operator";
}

public static class OperatorAccess
{
    private const string Cookie = CookieAuthenticationDefaults.AuthenticationScheme;
    public static readonly string[] Roles = ["Owner", "Operations", "Support", "Finance"];

    public static ClaimsPrincipal? FromToken(ClaimsPrincipal source, string issuer, AccessSettings settings)
    {
        if (issuer != settings.Authority) return null;
        var subject = source.FindFirstValue("sub");
        if (string.IsNullOrWhiteSpace(subject) ||
            !(source.HasClaim("amr", "mfa") || !string.IsNullOrWhiteSpace(settings.Acr) && source.HasClaim("acr", settings.Acr)))
            return null;
        var roles = Roles.Where(role => source.HasClaim("roles", role)).ToArray();
        return roles.Length == 0 ? null : Principal(settings.Authority + "|" + subject, roles);
    }

    public static ClaimsPrincipal Principal(string actor, string[] roles)
    {
        var identity = new ClaimsIdentity(Cookie);
        identity.AddClaim(new Claim(ClaimTypes.Name, actor));
        foreach (var role in roles) identity.AddClaim(new Claim(ClaimTypes.Role, role));
        return new ClaimsPrincipal(identity);
    }

    public static void Register(IServiceCollection services, AccessSettings settings)
    {
        services.AddSingleton<FleetBudget>();
        services.AddSingleton(settings);
        services.AddSingleton<IAccessAudit, AccessAudit>();
        services.AddSingleton<EmergencyAccess>();
        services.AddDataProtection().UseEphemeralDataProtectionProvider();
        services.AddAuthentication(Cookie).AddCookie(options =>
        {
            options.Cookie.Name = "__Host-TrombaOperator";
            options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
            options.Cookie.SameSite = SameSiteMode.Lax;
            options.SlidingExpiration = false;
            options.ExpireTimeSpan = TimeSpan.FromHours(1);
            options.Events.OnValidatePrincipal = async ctx =>
            {
                if (ctx.Principal?.FindFirstValue("emergencyVersion") is { } version &&
                    !ctx.HttpContext.RequestServices.GetRequiredService<EmergencyAccess>().Current(version))
                {
                    await Audit(ctx.HttpContext, "Emergency", "revoked");
                    ctx.RejectPrincipal();
                    await ctx.HttpContext.SignOutAsync(Cookie);
                }
            };
        }).AddOpenIdConnect("oidc", options =>
        {
            options.Authority = settings.Authority;
            options.ClientId = settings.ClientId;
            options.ClientSecret = settings.ClientSecret;
            options.ResponseType = OpenIdConnectResponseType.Code;
            options.ResponseMode = OpenIdConnectResponseMode.Query;
            options.UsePkce = true;
            options.MapInboundClaims = false;
            options.Scope.Clear();
            options.Scope.Add("openid");
            options.Events.OnTokenValidated = ctx =>
            {
                if (ctx.Principal == null ||
                    FromToken(ctx.Principal, ctx.SecurityToken.Issuer, settings) is not { } principal)
                    ctx.Fail("Operator access denied.");
                else ctx.Principal = principal;
                return Task.CompletedTask;
            };
            options.Events.OnTicketReceived = async ctx =>
            {
                ctx.HttpContext.User = ctx.Principal!;
                if (!await Audit(ctx.HttpContext, "OIDC", "accepted"))
                {
                    ctx.HandleResponse();
                    ctx.Response.StatusCode = 503;
                }
            };
            options.Events.OnRemoteFailure = async ctx =>
            {
                ctx.HandleResponse();
                ctx.Response.StatusCode = await Audit(ctx.HttpContext, "OIDC", "denied") ? 403 : 503;
            };
        });
    }

    public static Task<bool> Audit(HttpContext context, string action, string outcome) =>
        context.RequestServices.GetRequiredService<IAccessAudit>().WriteAsync(context, action, outcome);

    public static bool Allowed(ClaimsPrincipal actor, string action) => action switch
    {
        "GetAiAllocations" or "GetSubscriptions" => actor.IsInRole("Finance") || actor.IsInRole("Owner"),
        "SyncSubscription" or "ConfirmSubscriptionPlan" => actor.IsInRole("Owner"),
        "GetCompanies" => actor.IsInRole("Support") || actor.IsInRole("Operations") || actor.IsInRole("Owner"),
        "GetRegions" => actor.IsInRole("Operations") || actor.IsInRole("Owner"),
        "GetSandbox" or "RunSandbox" or "ExportSandbox" => actor.IsInRole("Owner"),
        "ExportRegion" or "ImportRegion" => actor.IsInRole("Owner"),
        "GetBackups" or "GetOperations" or "BackUpCompany" or "UpgradeCompany" or "GetRollouts" or "PlanRollout" or "AdvanceRollout" or "GetModulePlans" =>
            actor.IsInRole("Operations") || actor.IsInRole("Owner"),
        "CreateCompany" or "RemoveCompany" or "SuspendCompany" or "ResumeCompany" or "DownloadBackup"
            or "DeleteBackup" or "PublishPolicy" => actor.IsInRole("Owner"),
        _ => false
    };

    public static async Task Guard(HttpContext context, RequestDelegate next)
    {
        context.Response.Headers.CacheControl = "no-store";
        var endpoint = context.GetEndpoint();
        if (endpoint == null || endpoint.Metadata.GetMetadata<PublicRoute>() != null)
        {
            await next(context);
            return;
        }
        var action = endpoint.Metadata.GetMetadata<IEndpointNameMetadata>()?.EndpointName ?? "Unknown";
        var signedIn = context.User.Identity?.IsAuthenticated == true;
        var allowed = signedIn && Allowed(context.User, action);
        if (!await Audit(context, action, allowed ? "authorized" : "denied"))
        {
            await Results.Problem(statusCode: 503, detail: "Audit unavailable.").ExecuteAsync(context);
            return;
        }
        if (!allowed)
        {
            await Results.Problem(statusCode: signedIn ? 403 : 401).ExecuteAsync(context);
            return;
        }
        var outcome = "failed";
        try
        {
            await next(context);
            outcome = context.Response.StatusCode.ToString();
        }
        finally
        {
            if (action != "GetCompanies")
                await Audit(context, action, outcome);
        }
    }

    public sealed record PublicRoute;
    public sealed record Session(bool Managed, bool SignedIn, string[] Roles, bool Emergency, bool LocalPassword, bool Sandbox = false);

    public static void Map(WebApplication app, bool managed, bool localPassword)
    {
        app.MapGet("/auth/session", (HttpContext ctx) => new Session(managed,
            ctx.User.Identity?.IsAuthenticated == true, Roles.Where(ctx.User.IsInRole).ToArray(),
            ctx.User.HasClaim(c => c.Type == "emergencyVersion"), localPassword,
            localPassword && ctx.User.IsInRole("Owner") && app.Configuration.GetValue<bool>("OPERATOR_SANDBOX"))).WithMetadata(new PublicRoute());
        app.MapPost("/auth/local", LocalPassword.LoginAsync).Produces(204).WithMetadata(new PublicRoute());
        app.MapGet("/auth/login", () => managed && !localPassword ? Results.Challenge(new AuthenticationProperties { RedirectUri = "/" }, ["oidc"]) : Results.NotFound())
            .WithMetadata(new PublicRoute());
        app.MapPost("/auth/emergency", (HttpContext ctx, EmergencyAccess.Credentials input) =>
            managed && !localPassword ? EmergencyAccess.LoginAsync(ctx, input, ctx.RequestServices.GetRequiredService<EmergencyAccess>())
                    : Task.FromResult(Results.NotFound())).Produces(204).WithMetadata(new PublicRoute());
        app.MapPost("/auth/logout", async (HttpContext ctx) =>
        {
            if (!managed) return Results.NotFound();
            await ctx.SignOutAsync(Cookie);
            return await Audit(ctx, "Logout", "signed-out") ? Results.NoContent() : Results.StatusCode(503);
        }).Produces(204).WithMetadata(new PublicRoute());
    }
}
