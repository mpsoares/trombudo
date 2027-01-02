using System.Data.Common;
using Microsoft.AspNetCore.Mvc;

namespace TrombaOperator;

public static class CompanyEndpoints
{
    public static void MapCompanies(this WebApplication app)
    {
        var api = app.MapGroup("/api/companies").ProducesProblem(500);
        api.MapGet("", ListAsync).WithName("GetCompanies").Produces<CompaniesResponse>();

        var manage = api.MapGroup("").AddEndpointFilter(async (context, next) =>
        {
            if (context.HttpContext.RequestServices.GetService<CompanyManager>() is null)
                return Results.Problem("This tool was installed without a database server, so it only shows companies.", statusCode: 409);
            try
            {
                return await next(context);
            }
            catch (ManagementException ex)
            {
                return Results.Problem(ex.Message, statusCode: ex.Status);
            }
            catch (DbException ex)
            {
                context.HttpContext.RequestServices.GetRequiredService<ILogger<CompanyManager>>().LogWarning(ex, "The database server did not answer");
                return Results.Problem($"The database server cannot be used: {ex.Message}", statusCode: 503);
            }
        }).ProducesProblem(409).ProducesProblem(502).ProducesProblem(503);

        RolloutPlanner.Register(manage);
        manage.MapPost("", async (CreateCompanyRequest request, HttpContext context, CancellationToken ct) =>
        {
            var manager = Manager(context);
            if (manager.Validate(request) is { } errors) return Results.ValidationProblem(errors);
            // The answer holds a password.
            context.Response.Headers.CacheControl = "no-store";
            return Results.Json(await manager.CreateAsync(request, ct), statusCode: StatusCodes.Status202Accepted);
        }).WithName("CreateCompany").Produces<CreateCompanyResponse>(202).ProducesValidationProblem();

        manage.MapPost("/{name}/suspend", async (string name, HttpContext context, CancellationToken ct) =>
            Results.Json(await Manager(context).SuspendAsync(name, ct), statusCode: 202))
            .WithName("SuspendCompany").Produces<Operation>(202).ProducesProblem(404);
        manage.MapPost("/{name}/resume", async (string name, HttpContext context, CancellationToken ct) =>
            Results.Json(await Manager(context).ResumeAsync(name, ct), statusCode: 202))
            .WithName("ResumeCompany").Produces<Operation>(202).ProducesProblem(404);
        manage.MapPost("/{name}/backup", async (string name, HttpContext context, CancellationToken ct) =>
            Results.Json(await Manager(context).BackUpAsync(name, ct), statusCode: 202))
            .WithName("BackUpCompany").Produces<Operation>(202).ProducesProblem(404);
        manage.MapPost("/{name}/upgrade", async (string name, HttpContext context, CancellationToken ct) =>
            Results.Json(await Manager(context).UpgradeAsync(name, ct), statusCode: 202))
            .WithName("UpgradeCompany").Produces<Operation>(202).ProducesProblem(404);
        manage.MapDelete("/{name}", async (string name, [FromBody] RemoveCompanyRequest request, HttpContext context, CancellationToken ct) =>
            Results.Json(await Manager(context).RemoveAsync(name, request, ct), statusCode: 202))
            .WithName("RemoveCompany").Produces<Operation>(202).ProducesProblem(400).ProducesProblem(404);

        // These work without the database server, and for removed companies.
        manage.MapGet("/{name}/backups", (string name, HttpContext context) => Results.Ok(Backups(context).ListOf(name)))
            .WithName("GetBackups").Produces<IReadOnlyList<Backup>>();
        manage.MapGet("/{name}/backups/{id}", (string name, string id, HttpContext context) =>
        {
            if (Backups(context).PathOf(name, id) is not { } path) return Results.Problem("There is no such backup.", statusCode: 404);
            context.Response.Headers.CacheControl = "no-store";
            return Results.File(path, "application/x-tar", $"{name}-{id}.tar");
        }).WithName("DownloadBackup").Produces(200, contentType: "application/x-tar").ProducesProblem(404);
        manage.MapDelete("/{name}/backups/{id}", (string name, string id, HttpContext context) =>
            Backups(context).Delete(name, id) ? Results.NoContent() : Results.Problem("There is no such backup.", statusCode: 404))
            .WithName("DeleteBackup").Produces(204).ProducesProblem(404);

        manage.MapGet("/{name}/operations", async (string name, HttpContext context, CancellationToken ct) =>
            Results.Ok(await context.RequestServices.GetRequiredService<IHistory>().OfAsync(name, ct)))
            .WithName("GetOperations").Produces<IReadOnlyList<Operation>>();
    }

    public static CompaniesResponse FilterBudgets(CompaniesResponse list, System.Security.Claims.ClaimsPrincipal user)
    {
        if (user.IsInRole("Owner")) return list;
        return list with
        {
            Companies = [.. list.Companies.Select(c => c.Policy?.Desired is { Budget: not null } desired
                ? c with { Policy = c.Policy with { Desired = desired with { Budget = null } } }
                : c)]
        };
    }

    private static CompanyManager Manager(HttpContext context) => context.RequestServices.GetRequiredService<CompanyManager>();

    private static BackupStore Backups(HttpContext context) => context.RequestServices.GetRequiredService<BackupStore>();

    private static async Task<CompaniesResponse> ListAsync(CompanyReader reader, HttpContext context, ILogger<CompanyManager> logger, CancellationToken ct)
    {
        var list = await reader.ListAsync(ct);
        if (context.RequestServices.GetService<AccessSettings>() != null &&
            !OperatorAccess.Allowed(context.User, "GetOperations"))
            return list with
            {
                Companies = [.. list.Companies.Select(c => c with
                {
                    LastOperation = null, Problems = [], Address = null, CreatedAt = null, Policy = null
                })],
                Management = null, RemovedWithBackups = null
            };
        if (context.RequestServices.GetService<AccessSettings>() == null)
            list = list with { Companies = [.. list.Companies.Select(c => c with { Policy = null })] };
        else
        {
            list = FilterBudgets(list, context.User);
            var readerUsage = context.RequestServices.GetRequiredService<UsageReader>();
            var companies = list.Companies.ToArray();
            await Parallel.ForEachAsync(Enumerable.Range(0, companies.Length), new ParallelOptions
                { MaxDegreeOfParallelism = 8, CancellationToken = ct }, async (index, token) =>
            {
                var company = companies[index];
                if (company.Policy is { } policy && company.State == CompanyState.Running)
                    companies[index] = company with { Policy = policy with { Usage = await readerUsage.ReadAsync(company.Name, false, token) } };
            });
            list = list with { Companies = companies };
        }
        if (context.RequestServices.GetService<CompanyManager>() is not { } manager) return list;
        list = list with
        {
            Management = manager.Status,
            RemovedWithBackups = [.. Backups(context).Companies().Except(list.Companies.Select(c => c.Name))],
        };
        if (manager.Status.Problem is not null) return list;
        try
        {
            var latest = (await context.RequestServices.GetRequiredService<IHistory>().LatestAsync(ct)).ToDictionary(o => o.Company);
            return list with { Companies = [.. list.Companies.Select(c => c with { LastOperation = latest.GetValueOrDefault(c.Name) })] };
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            // The companies run without the history, so the list has to work without it too.
            logger.LogWarning(ex, "The history could not be read");
            return list with { Management = manager.Status with { Problem = "The history cannot be read: the database server does not answer." } };
        }
    }
}
