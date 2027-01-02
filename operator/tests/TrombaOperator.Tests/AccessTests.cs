using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.Extensions.Options;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using OtpNet;
using Xunit;

namespace TrombaOperator.Tests;

public sealed class AccessTests : IDisposable
{
    private readonly DirectoryInfo folder = Directory.CreateTempSubdirectory("operator-access-");
    private const string Password = "sample-for-tests-only";
    private readonly byte[] seed = System.Security.Cryptography.RandomNumberGenerator.GetBytes(20);
    private string Hash => Path.Combine(folder.FullName, "hash");
    private string Seed => Path.Combine(folder.FullName, "seed");
    private string Audit => Path.Combine(folder.FullName, "access.jsonl");
    private AccessSettings Settings => new("https://localhost", "https://id.example", "app", "secret", "strong",
        Hash, Seed, folder.FullName);

    private WebApplicationFactory<Program> Managed(bool volume = true)
    {
        File.WriteAllText(Hash, new PasswordHasher<string>().HashPassword("emergency", Password));
        File.WriteAllText(Seed, Base32Encoding.ToString(seed));
        return new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
        {
            b.UseSetting("OPERATOR_ACCESS", "Managed");
            foreach (var field in typeof(AccessSettings).GetProperties())
                b.UseSetting("Access:" + field.Name, (string)field.GetValue(Settings)!);
            if (!volume) b.UseSetting("Access:AuditFolder", Path.Combine(folder.FullName, "missing"));
            b.ConfigureTestServices(services => services.AddSingleton<ICluster>(
                new FakeCluster().With("company-acme", FakeCluster.Installed("1.3.0"))));
        });
    }

    private static HttpClient Browser(WebApplicationFactory<Program> app)
    {
        var client = app.CreateClient(new() { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false });
        client.DefaultRequestHeaders.Add("Origin", "https://localhost");
        return client;
    }

    [Fact]
    public void MissingModeDoesNotSelectLegacy()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(
            new Dictionary<string, string?> { ["Access:Authority"] = Settings.Authority }).Build();
        Assert.Throws<InvalidOperationException>(() => AccessSettings.Read(config));
    }

    [Theory]
    [InlineData("amr","mfa","Operations",true)]
    [InlineData("acr","strong","Owner",true)]
    [InlineData("amr","pwd","Owner",false)]
    [InlineData("acr","other","Support",false)]
    [InlineData("amr","mfa","Admin",false)]
    public void RequiresKnownRolesAndAssurance(string type, string value, string role, bool allowed)
    {
        var token = new ClaimsPrincipal(new ClaimsIdentity(new Claim[]
        {
            new("sub","123"), new(type, value), new("roles",role), new(ClaimTypes.Role,"Owner")
        }));
        Assert.Null(OperatorAccess.FromToken(token, "https://other.example", Settings));
        var actor = OperatorAccess.FromToken(token, Settings.Authority, Settings);
        Assert.Equal(allowed, actor != null);
        Assert.Equal(allowed && role == "Owner", actor?.IsInRole("Owner") ?? false);
    }

    [Theory]
    [InlineData("Owner",true,true,true)]
    [InlineData("Operations",true,true,false)]
    [InlineData("Support",true,false,false)]
    [InlineData("Finance",false,false,false)]
    public void RoleMatrix(string role, bool health, bool maintenance, bool owner)
    {
        var actor = OperatorAccess.Principal("user", [role]);
        Assert.Equal(health, OperatorAccess.Allowed(actor,"GetCompanies"));
        Assert.Equal(maintenance, OperatorAccess.Allowed(actor,"GetRegions"));
        Assert.Equal(owner, OperatorAccess.Allowed(actor,"ExportRegion"));
        Assert.Equal(owner, OperatorAccess.Allowed(actor,"ImportRegion"));
        foreach (var action in new[] { "GetSandbox", "RunSandbox", "ExportSandbox" })
            Assert.Equal(owner, OperatorAccess.Allowed(actor, action));
        foreach (var action in new[] { "BackUpCompany","UpgradeCompany","GetRollouts","PlanRollout","AdvanceRollout","GetBackups","GetOperations" })
            Assert.Equal(maintenance, OperatorAccess.Allowed(actor, action));
        foreach (var action in new[] { "DownloadBackup","DeleteBackup","CreateCompany","SuspendCompany","RemoveCompany","ResumeCompany" })
            Assert.Equal(owner, OperatorAccess.Allowed(actor, action));
        Assert.Equal(role is "Finance" or "Owner", OperatorAccess.Allowed(actor,"GetAiAllocations"));
        Assert.Equal(role is "Finance" or "Owner", OperatorAccess.Allowed(actor,"GetSubscriptions"));
        Assert.Equal(owner, OperatorAccess.Allowed(actor,"SyncSubscription"));
        Assert.Equal(owner, OperatorAccess.Allowed(actor,"ConfirmSubscriptionPlan"));
        Assert.Equal(owner, OperatorAccess.Allowed(actor,"PublishPolicy"));
        Assert.False(OperatorAccess.Allowed(actor,"FutureEndpoint"));
    }

    [Fact]
    public async Task OfflineLoginRejectsReplayAndRotationInvalidatesSession()
    {
        using var app = Managed();
        using var client = Browser(app);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/companies/acme/backups/example")).StatusCode);
        var code = new Totp(seed).ComputeTotp();
        var input = new EmergencyAccess.Credentials(Password, code);
        const string login = "/auth/emergency";
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync(login, input with { Password = "wrong" })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync(login, input with { Code = "" })).StatusCode);
        var response = await client.PostAsJsonAsync(login, input);
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        var cookie = response.Headers.GetValues("Set-Cookie").Single().Split(';')[0].Split('=', 2)[1];
        var ticket = Cookies(app).TicketDataFormat.Unprotect(cookie)!;
        Assert.Equal(TimeSpan.FromMinutes(15), ticket.Properties.ExpiresUtc - ticket.Properties.IssuedUtc);
        Assert.False(ticket.Properties.AllowRefresh);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/companies")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync(login, input)).StatusCode);
        File.WriteAllText(Hash, "rotated");
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/companies")).StatusCode);
        var audit = File.ReadAllText(Audit);
        Assert.Contains("accepted", audit);
        Assert.Contains("revoked", audit);
        Assert.DoesNotContain(Password, audit);
        Assert.DoesNotContain(Base32Encoding.ToString(seed), audit);
    }

    [Fact]
    public async Task MissingBothAuditDestinationsDeniesEmergency()
    {
        using var app = Managed(false);
        using var client = Browser(app);
        var result = await client.PostAsJsonAsync("/auth/emergency", new EmergencyAccess.Credentials(Password, new Totp(seed).ComputeTotp()));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, result.StatusCode);
        Assert.False(result.Headers.Contains("Set-Cookie"));
    }

    [Fact]
    public async Task EmergencyAttemptsAreLimited()
    {
        using var app = Managed();
        using var client = Browser(app);
        for (var i = 0; i < 6; i++)
        {
            var result = await client.PostAsJsonAsync("/auth/emergency", new EmergencyAccess.Credentials("wrong", ""));
            Assert.Equal(i == 5 ? HttpStatusCode.TooManyRequests : HttpStatusCode.Forbidden, result.StatusCode);
        }
    }

    private static CookieAuthenticationOptions Cookies(WebApplicationFactory<Program> app) =>
        app.Services.GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>().Get("Cookies");

    [Theory]
    [InlineData("Support", 200, 403, 403)]
    [InlineData("Operations", 200, 409, 403)]
    [InlineData("Owner", 200, 409, 409)]
    [InlineData("Finance", 403, 403, 403)]
    public async Task EnforcesRolesBeforeCompanyManagement(string role, int list, int upgrade, int download)
    {
        using var app = Managed();
        using var browser = Browser(app);
        var options = Cookies(app);
        var ticket = new AuthenticationTicket(OperatorAccess.Principal("actor", [role]), "Cookies");
        browser.DefaultRequestHeaders.Add("Cookie", options.Cookie.Name + "=" + options.TicketDataFormat.Protect(ticket));
        var companies = await browser.GetAsync("/api/companies");
        Assert.Equal(list, (int)companies.StatusCode);
        if (role == "Support")
        {
            var data = await companies.Content.ReadFromJsonAsync<CompaniesResponse>();
            var company = Assert.Single(data!.Companies);
            Assert.Empty(company.Problems);
            Assert.Null(company.Address);
            Assert.Null(company.LastOperation);
            Assert.Null(data.RemovedWithBackups);
        }
        Assert.Equal(upgrade, (int)(await browser.PostAsync("/api/companies/acme/upgrade", null)).StatusCode);
        Assert.Equal(download, (int)(await browser.GetAsync("/api/companies/acme/backups/sample")).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await browser.PostAsync("/auth/logout", null)).StatusCode);
    }

    [Theory]
    [InlineData("Operations", false)]
    [InlineData("Owner", true)]
    public void CompanyDashboardRestrictsBudgetDetails(string role, bool receivesBudget)
    {
        var budget = new AiBudget("2027-01", false, 50, 20, 50, 30, [new("private-model", 5, 1, 10)]);
        var desired = new TenantPolicy(1, "acme", 3, "Acme", "Professional", Budget: budget);
        var company = new Company("acme", "company-acme", null, CompanyState.Running, null, "1.0.0",
            VersionStatus.Current, false, [], Policy: new(desired, 3));
        var response = CompanyEndpoints.FilterBudgets(new("1.0.0", true, [company]), OperatorAccess.Principal("actor", [role]));
        var policy = Assert.Single(response.Companies).Policy!;
        Assert.Equal("Professional", policy.Desired!.Plan);
        Assert.Equal(3, policy.AppliedRevision);
        Assert.Equal(receivesBudget, policy.Desired.Budget != null);
        Assert.Equal(receivesBudget, System.Text.Json.JsonSerializer.Serialize(response).Contains("private-model"));
        Assert.NotNull(company.Policy!.Desired!.Budget);
    }

    public void Dispose() => folder.Delete(recursive: true);
}
