using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Governance.Contracts;
using TrombaPortal.Modules.Governance.Services;

namespace TrombaPortal.Modules.Governance.Endpoints;

/// <summary>What the company sells. Rules: <c>plan/specs/cra.md</c>, section 3.2.</summary>
internal static class ProductEndpoints
{
    private const string Route = "/api/v1/products";

    internal static void MapProducts(this IEndpointRouteBuilder endpoints)
    {
        var read = endpoints.MapGroup(Route).RequireAuthorization(AuthPolicies.RequireAppSecAuditor).WithTags("Compliance");
        read.MapGet("", async (TrombaDbContext db, CancellationToken ct) => Results.Ok(await LoadAsync(db, null, ct)))
            .WithName("ListProducts").Produces<ProductResponse[]>();
        read.MapGet("/{id:guid}", async (Guid id, TrombaDbContext db, CancellationToken ct) =>
                await LoadAsync(db, id, ct) is [var product] ? Results.Ok(product) : NotFound())
            .WithName("GetProduct").Produces<ProductResponse>().ProducesProblem(404);

        var write = endpoints.MapGroup(Route).RequireAuthorization(AuthPolicies.RequireAdmin).WithTags("Compliance");
        write.MapPost("", CreateAsync).WithName("CreateProduct").Produces<ProductResponse>(201).ProducesValidationProblem().ProducesProblem(409);
        write.MapPut("/{id:guid}", UpdateAsync).WithName("UpdateProduct").Produces<ProductResponse>().ProducesValidationProblem().ProducesProblem(404).ProducesProblem(409);
        write.MapDelete("/{id:guid}", DeleteAsync).WithName("DeleteProduct").Produces(204).ProducesProblem(404).ProducesProblem(409);
    }

    private static async Task<ProductResponse[]> LoadAsync(TrombaDbContext db, Guid? id, CancellationToken ct)
    {
        var products = await db.Products.AsNoTracking().Where(p => id == null || p.Id == id)
            .Include(p => p.Projects).ThenInclude(p => p.Project).OrderBy(p => p.Name).ToListAsync(ct);
        var cases = await db.CraCases.Where(c => id == null || c.ProductId == id).GroupBy(c => c.ProductId)
            .Select(g => new { g.Key, All = g.Count(), Open = g.Count(c => c.Status != CraCaseStatus.Closed) }).ToDictionaryAsync(g => g.Key, ct);
        var releases = await db.Releases.Where(r => id == null || r.ProductId == id).GroupBy(r => r.ProductId)
            .Select(g => new { g.Key, Count = g.Count() }).ToDictionaryAsync(g => g.Key, g => g.Count, ct);
        return [.. products.Select(p => new ProductResponse(p.Id, p.Name, p.Manufacturer, p.Scope, p.ScopeReason,
            [.. p.MemberStates.Select(Enum.Parse<EuMemberState>)],
            [.. p.Projects.Select(x => new ProductProjectResponse(x.ProjectId, x.Project.Name, x.Project.IsArchived)).OrderBy(x => x.Name, StringComparer.OrdinalIgnoreCase)],
            cases.GetValueOrDefault(p.Id)?.Open ?? 0, cases.GetValueOrDefault(p.Id)?.All ?? 0, releases.GetValueOrDefault(p.Id), p.Version, p.CreatedAt))];
    }

    private static async Task<IResult> CreateAsync(SaveProductRequest request, ClaimsPrincipal user, TrombaDbContext db, CancellationToken ct)
    {
        var product = new Product { Id = Guid.NewGuid(), CreatedAt = DateTimeOffset.UtcNow };
        if (await ApplyAsync(db, product, request, ct) is { } invalid) return invalid;
        db.Products.Add(product);
        return await SaveAsync(db, user, product, "Product.Created", ct) ?? Results.Created($"{Route}/{product.Id}", (await LoadAsync(db, product.Id, ct))[0]);
    }

    private static async Task<IResult> UpdateAsync(Guid id, SaveProductRequest request, ClaimsPrincipal user, TrombaDbContext db, CancellationToken ct)
    {
        if (await db.Products.Include(p => p.Projects).FirstOrDefaultAsync(p => p.Id == id, ct) is not { } product) return NotFound();
        if (product.Version != request.Version) return Changed();
        if (await ApplyAsync(db, product, request, ct) is { } invalid) return invalid;
        return await SaveAsync(db, user, product, "Product.Updated", ct) ?? Results.Ok((await LoadAsync(db, id, ct))[0]);
    }

    private static async Task<IResult> DeleteAsync(Guid id, ClaimsPrincipal user, TrombaDbContext db, CancellationToken ct)
    {
        if (await db.Products.FirstOrDefaultAsync(p => p.Id == id, ct) is not { } product) return NotFound();
        db.Products.Remove(product);
        AuditLogger.AddEntry(db, user, "Product.Deleted", nameof(Product), id, new { product.Name }, DateTimeOffset.UtcNow);
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateConcurrencyException)
        {
            return Changed();
        }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.ForeignKeyViolation or PostgresErrorCodes.RestrictViolation })
        {
            return Results.Problem(statusCode: 409, title: "This product has cases or releases",
                detail: "Its records have to be kept, also after a case is closed or a release is withdrawn.");
        }
        return Results.NoContent();
    }

    private static async Task<IResult?> ApplyAsync(TrombaDbContext db, Product product, SaveProductRequest request, CancellationToken ct)
    {
        var errors = new Dictionary<string, string[]>();
        var (name, manufacturer, reason) = (CraInput.Clean(request.Name), CraInput.Clean(request.Manufacturer), CraInput.Clean(request.ScopeReason));
        if (name is null or { Length: > 200 }) errors["name"] = ["Enter a name of at most 200 characters."];
        if (manufacturer is null or { Length: > 200 }) errors["manufacturer"] = ["Enter the manufacturer, with at most 200 characters."];
        if (!Enum.IsDefined(request.Scope)) errors["scope"] = ["Choose a scope."];
        if (request.Scope != ProductScope.Undecided && reason is null) errors["scopeReason"] = ["Say why the product is in scope or out of scope."];
        if (reason?.Length > 2000) errors["scopeReason"] = ["Use at most 2000 characters."];
        var states = (request.MemberStates ?? []).Distinct().ToArray();
        if (!states.All(Enum.IsDefined)) errors["memberStates"] = ["Choose EU countries only."];
        var projects = (request.ProjectIds ?? []).Distinct().ToArray();
        if (await db.Projects.CountAsync(p => projects.Contains(p.Id), ct) != projects.Length) errors["projectIds"] = ["One of these projects does not exist."];
        if (errors.Count > 0) return Results.ValidationProblem(errors);

        (product.Name, product.Manufacturer, product.Scope, product.ScopeReason) = (name!, manufacturer!, request.Scope, reason);
        product.MemberStates = [.. states.Select(s => s.ToString()).Order(StringComparer.Ordinal)];
        product.Projects.RemoveAll(p => !projects.Contains(p.ProjectId));
        product.Projects.AddRange(projects.Except(product.Projects.Select(p => p.ProjectId)).ToArray().Select(p => new ProductProject { ProductId = product.Id, ProjectId = p }));
        product.Version++;
        return null;
    }

    private static async Task<IResult?> SaveAsync(TrombaDbContext db, ClaimsPrincipal user, Product product, string action, CancellationToken ct)
    {
        AuditLogger.AddEntry(db, user, action, nameof(Product), product.Id, new
        {
            product.Name, product.Manufacturer, product.Scope, product.ScopeReason, product.MemberStates, projects = product.Projects.Select(p => p.ProjectId)
        }, DateTimeOffset.UtcNow);
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateConcurrencyException)
        {
            return Changed();
        }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation, ConstraintName: "IX_products_Name_lower" })
        {
            return Results.Problem(statusCode: 409, title: "There is a product with this name already");
        }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.ForeignKeyViolation })
        {
            return Results.Problem(statusCode: 409, title: "One of these projects was deleted in the meantime");
        }
        return null;
    }

    private static IResult NotFound() => Results.Problem(statusCode: 404, title: "Product not found");

    private static IResult Changed() => Results.Problem(statusCode: 409, title: "Someone else changed this product", detail: "Reload the page and make your change again.");
}
