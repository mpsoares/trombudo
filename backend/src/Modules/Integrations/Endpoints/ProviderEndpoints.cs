using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Contracts;
using TrombaPortal.Modules.Integrations.Services;

namespace TrombaPortal.Modules.Integrations.Endpoints;

internal static class ProviderEndpoints
{
    internal static void MapProviders(this IEndpointRouteBuilder endpoints)
    {
        var admin = endpoints.MapGroup("/api/v1/integrations").RequireAuthorization(AuthPolicies.RequireAdmin).WithTags("Integrations");

        admin.MapGet("/provider", (ProviderSettingsService service, CancellationToken ct) => service.ProviderAsync(ct)).WithName("GetIntegrationProvider");
        admin.MapPost("/provider/preview", (ProviderSwitchPreviewRequest body, ProviderSettingsService service, CancellationToken ct) =>
                RunAsync(() => service.PreviewAsync(body.Provider, ct)))
            .WithName("PreviewIntegrationProvider").Produces<ProviderSwitchPreview>().ProducesValidationProblem();
        admin.MapPut("/provider", (UpdateIntegrationProviderRequest body, ProviderSettingsService service, ClaimsPrincipal user, CancellationToken ct) =>
                RunAsync(() => service.SwitchAsync(body, Actor(user), ct)))
            .WithName("UpdateIntegrationProvider").Produces<IntegrationProviderResponse>().ProducesValidationProblem().ProducesProblem(409);

        admin.MapGet("/github", (ProviderSettingsService service, CancellationToken ct) => service.GitHubAsync(ct)).WithName("GetGitHubSettings");
        admin.MapPut("/github", (UpdateGitHubSettingsRequest body, ProviderSettingsService service, ClaimsPrincipal user, CancellationToken ct) =>
                RunAsync(() => service.UpdateGitHubAsync(body, Actor(user), ct)))
            .WithName("UpdateGitHubSettings").Produces<GitHubSettingsResponse>().ProducesValidationProblem().ProducesProblem(409).ProducesProblem(502);
        admin.MapPost("/github/test", (ProviderSettingsService service, CancellationToken ct) => RunAsync(() => service.TestAsync(ct)))
            .WithName("TestGitHubConnection").Produces<GitHubConnectionTest>().ProducesProblem(400).ProducesProblem(502);
        admin.MapPost("/github/deliveries/release", (ReleaseGitHubDeliveryRequest body, ProviderSettingsService service, ClaimsPrincipal user, CancellationToken ct) =>
                RunAsync(() => service.ReleaseAsync(body.DeliveryKey, Actor(user), ct)))
            .WithName("ReleaseGitHubDelivery").Produces<GitHubSettingsResponse>().ProducesProblem(404).ProducesProblem(409);

        admin.MapGet("/github/projects/{id:guid}", (Guid id, ProviderSettingsService service, CancellationToken ct) => RunAsync(() => service.ProjectAsync(id, ct)))
            .WithName("GetGitHubProjectSettings").Produces<GitHubProjectResponse>().ProducesProblem(404);
        admin.MapPut("/github/projects/{id:guid}", (Guid id, UpdateGitHubProjectRequest body, ProviderSettingsService service, ClaimsPrincipal user, CancellationToken ct) =>
                RunAsync(() => service.UpdateProjectAsync(id, body, Actor(user), ct)))
            .WithName("UpdateGitHubProjectSettings").Produces<GitHubProjectResponse>()
            .ProducesValidationProblem().ProducesProblem(404).ProducesProblem(409).ProducesProblem(502);
    }

    private static string Actor(ClaimsPrincipal user) => user.Identity?.Name ?? user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown";

    private static async Task<IResult> RunAsync<T>(Func<Task<T>> action)
    {
        try
        {
            return Results.Ok(await action());
        }
        catch (ProviderSettingsException ex) when (ex.Field is not null)
        {
            return Results.ValidationProblem(new Dictionary<string, string[]> { [ex.Field] = [ex.Message] }, title: ex.Message);
        }
        catch (ProviderSettingsException ex)
        {
            return Results.Problem(title: ex.Message, statusCode: ex.StatusCode);
        }
        catch (DeliveryBusyException ex)
        {
            return Results.Problem(title: ex.Message, statusCode: StatusCodes.Status409Conflict);
        }
        catch (GitHubException ex)
        {
            return Results.Problem(title: ex.Message,
                statusCode: ex.Failure == GitHubFailure.Blocked ? StatusCodes.Status400BadRequest : StatusCodes.Status502BadGateway);
        }
        catch (CryptographicException)
        {
            return Results.Problem(title: "The saved GitHub private key cannot be read. Enter it again.", statusCode: StatusCodes.Status400BadRequest);
        }
    }
}
