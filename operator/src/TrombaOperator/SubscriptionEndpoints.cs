using System.Text.Json;

namespace TrombaOperator;

public static class SubscriptionEndpoints
{
    public static void MapSubscriptions(this WebApplication app)
    {
        var group = app.MapGroup("/api/subscriptions").AddEndpointFilter(async (context, next) =>
        {
            if (context.HttpContext.RequestServices.GetService<AccessSettings>() == null)
                return Results.NotFound();
            try { return await next(context); }
            catch (ManagementException ex) { return Results.Problem(ex.Message, statusCode: ex.Status); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or
                HttpRequestException or TimeoutException or OperationCanceledException or System.Data.Common.DbException)
            {
                return Results.Problem("Subscription storage or provider unavailable.", statusCode: 503);
            }
        }).ProducesProblem(409).ProducesProblem(502).ProducesProblem(503);

        static Subscriptions Service(HttpContext ctx) => ctx.RequestServices.GetRequiredService<Subscriptions>();
        group.MapGet("", async (HttpContext ctx, CancellationToken ct) =>
            Results.Ok(await Service(ctx).ListAsync(ctx.User.IsInRole("Owner"), ct)))
            .WithName("GetSubscriptions").Produces<SubscriptionList>();
        group.MapPost("/{name}/sync", async (string name, SubscriptionSync input, HttpContext ctx, CancellationToken ct) =>
        {
            await Service(ctx).SyncAsync(name, input, ct);
            return Results.NoContent();
        }).WithName("SyncSubscription").Produces(204);
        group.MapPost("/{name}/confirm", async (string name, PlanConfirmation input, HttpContext ctx, CancellationToken ct) =>
        {
            await Service(ctx).ConfirmAsync(name, input, ct);
            return Results.Accepted();
        }).WithName("ConfirmSubscriptionPlan").Produces(202);
    }
}
