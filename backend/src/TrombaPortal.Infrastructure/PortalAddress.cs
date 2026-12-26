using Microsoft.Extensions.Configuration;
using TrombaPortal.Infrastructure.Observability;

namespace TrombaPortal.Infrastructure;

/// <summary>
/// The address people open the portal at (<c>Portal:PublicUrl</c>). Behind a proxy that ends HTTPS, a request shows only the
/// internal address, so anything that leaves the portal has to use this one.
/// </summary>
public static class PortalAddress
{
    /// <summary>Without a trailing slash. Null when not set, or not an http or https address without credentials.</summary>
    public static string? From(IConfiguration configuration) =>
        ObservabilityLinksOptions.SanitizeHttpUrl(configuration["Portal:PublicUrl"]) is { } url
            ? new Uri(url).GetLeftPart(UriPartial.Path).TrimEnd('/')
            : null;
}
