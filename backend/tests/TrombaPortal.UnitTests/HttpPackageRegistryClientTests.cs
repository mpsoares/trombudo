using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Scanning;
using TrombaPortal.Modules.Scanning.Services.PackageHealth;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class HttpPackageRegistryClientTests
{
    [Fact]
    public async Task NuGet_ReadsInlineAndSameOriginOutOfLinePages_IgnoresCrossOrigin_AndParsesDeprecationAndUnlisted()
    {
        var requestedUrls = new List<string>();
        var handler = new StubHandler(req =>
        {
            var url = req.RequestUri!.AbsoluteUri;
            requestedUrls.Add(url);

            if (url == "https://nuget.test/v3/my.pkg/index.json")
            {
                return JsonResponse(new
                {
                    items = new object[]
                    {
                        new
                        {
                            items = new object[]
                            {
                                new
                                {
                                    catalogEntry = new
                                    {
                                        version = "1.0.0",
                                        listed = true,
                                        published = "2023-05-01T00:00:00Z",
                                        deprecation = new
                                        {
                                            reasons = new[] { "CriticalBugs", "Legacy" },
                                            message = "Use Replacement.Pkg",
                                            alternatePackage = new { id = "Replacement.Pkg" }
                                        }
                                    }
                                }
                            }
                        },
                        new Dictionary<string, object> { ["@id"] = "https://nuget.test/v3/my.pkg/page2.json" },
                        new Dictionary<string, object> { ["@id"] = "https://evil.other/v3/my.pkg/page3.json" }
                    }
                });
            }

            if (url == "https://nuget.test/v3/my.pkg/page2.json")
            {
                return JsonResponse(new
                {
                    items = new object[]
                    {
                        new
                        {
                            catalogEntry = new
                            {
                                version = "2.0.0",
                                listed = false,
                                published = "2025-01-01T00:00:00Z"
                            }
                        },
                        new
                        {
                            catalogEntry = new
                            {
                                version = "1.5.0",
                                listed = true,
                                published = "2024-06-10T00:00:00Z"
                            }
                        }
                    }
                });
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var client = CreateClient(handler);
        var meta = await client.FetchAsync("nuget", "My.Pkg", CancellationToken.None);

        Assert.Equal(PackageRegistryStatus.Ok, meta.Status);
        Assert.Equal("1.5.0", meta.LatestVersion); // newest *listed* version
        Assert.Equal(new DateTimeOffset(2024, 6, 10, 0, 0, 0, TimeSpan.Zero), meta.LatestPublishedAt);
        Assert.DoesNotContain("https://evil.other/v3/my.pkg/page3.json", requestedUrls);

        Assert.NotNull(meta.Versions);
        var v1 = meta.Versions!["1.0.0"];
        Assert.True(v1.IsDeprecated);
        Assert.Equal("Use Replacement.Pkg", v1.DeprecationMessage);
        Assert.Equal(["CriticalBugs", "Legacy"], v1.DeprecationReasons!);
        Assert.Equal("Replacement.Pkg", v1.AlternativePackage);
        Assert.False(v1.IsUnlisted);

        var v2 = meta.Versions["2.0.0"];
        Assert.True(v2.IsUnlisted);
        Assert.False(v2.IsDeprecated);
    }

    [Fact]
    public async Task Npm_ParsesDeprecationUnpublishedAndOversizedPackument()
    {
        var handler = new StubHandler(req =>
        {
            var url = req.RequestUri!.AbsoluteUri;
            if (url == "https://npm.test/demo-pkg")
            {
                return JsonResponse(new Dictionary<string, object?>
                {
                    ["dist-tags"] = new Dictionary<string, string> { ["latest"] = "2.0.0" },
                    ["versions"] = new Dictionary<string, object?>
                    {
                        ["1.0.0"] = new { deprecated = "no longer maintained" },
                        ["2.0.0"] = new { }
                    },
                    ["time"] = new Dictionary<string, string>
                    {
                        ["created"] = "2020-01-01T00:00:00Z",
                        ["1.0.0"] = "2020-01-01T00:00:00Z",
                        ["1.5.0"] = "2021-01-01T00:00:00Z",
                        ["2.0.0"] = "2024-02-01T00:00:00Z"
                    }
                });
            }

            if (url == "https://npm.test/huge-pkg")
            {
                var huge = new string('a', 4096);
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(huge, Encoding.UTF8, "application/json")
                };
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var client = CreateClient(handler, npmMaxBytes: 1024);

        var meta = await client.FetchAsync("npm", "demo-pkg", CancellationToken.None);
        Assert.Equal(PackageRegistryStatus.Ok, meta.Status);
        Assert.Equal("2.0.0", meta.LatestVersion);
        Assert.Equal(new DateTimeOffset(2024, 2, 1, 0, 0, 0, TimeSpan.Zero), meta.LatestPublishedAt);
        Assert.True(meta.Versions!["1.0.0"].IsDeprecated);
        Assert.Equal("no longer maintained", meta.Versions["1.0.0"].DeprecationMessage);
        Assert.Contains("1.5.0", meta.TimeVersions!);
        Assert.DoesNotContain("1.5.0", meta.Versions.Keys);

        var oversized = await client.FetchAsync("npm", "huge-pkg", CancellationToken.None);
        Assert.Equal(PackageRegistryStatus.Error, oversized.Status);
        Assert.Contains("too large", oversized.ErrorSummary!, StringComparison.OrdinalIgnoreCase);

        var notFound = await client.FetchAsync("npm", "private-internal-pkg", CancellationToken.None);
        Assert.Equal(PackageRegistryStatus.NotFound, notFound.Status);
    }

    [Fact]
    public async Task RateLimit_RetriesOnceOn429_ThenReturnsRateLimitedOnSecond429()
    {
        var calls = 0;
        var handler = new StubHandler(_ =>
        {
            calls++;
            var resp = new HttpResponseMessage(HttpStatusCode.TooManyRequests);
            resp.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.Zero);
            return resp;
        });

        var client = CreateClient(handler);
        var meta = await client.FetchAsync("npm", "throttled", CancellationToken.None);

        Assert.Equal(2, calls);
        Assert.True(meta.RateLimited);
    }

    [Fact]
    public async Task FetchAsync_ExtractsNuGetLicenseExpressionAndNpmStringLicenseOnly()
    {
        var handler = new StubHandler(req =>
        {
            if (req.RequestUri!.AbsoluteUri.StartsWith("https://nuget.test/", StringComparison.Ordinal))
            {
                return JsonResponse(new
                {
                    items = new object[]
                    {
                        new
                        {
                            items = new object[]
                            {
                                new { catalogEntry = new { version = "1.0.0", listed = true, published = "2026-01-01T00:00:00Z", licenseExpression = "MIT" } },
                                new { catalogEntry = new { version = "2.0.0", listed = true, published = "2026-02-01T00:00:00Z", licenseUrl = "https://example.org/license" } }
                            }
                        }
                    }
                });
            }

            return JsonResponse(new Dictionary<string, object?>
            {
                ["dist-tags"] = new Dictionary<string, string> { ["latest"] = "2.0.0" },
                ["versions"] = new Dictionary<string, object?>
                {
                    ["1.0.0"] = new Dictionary<string, object?> { ["license"] = "Apache-2.0" },
                    ["2.0.0"] = new Dictionary<string, object?> { ["license"] = new { type = "MIT", url = "https://example.org" } }
                },
                ["time"] = new Dictionary<string, string>
                {
                    ["1.0.0"] = "2026-01-01T00:00:00Z",
                    ["2.0.0"] = "2026-02-01T00:00:00Z"
                }
            });
        });

        var client = CreateClient(handler);

        var nuget = await client.FetchAsync("nuget", "Sample.Pkg", CancellationToken.None);
        Assert.Equal("MIT", nuget.Versions!["1.0.0"].License);
        Assert.Null(nuget.Versions["2.0.0"].License);

        var npm = await client.FetchAsync("npm", "sample-npm", CancellationToken.None);
        Assert.Equal("Apache-2.0", npm.Versions!["1.0.0"].License);
        Assert.Null(npm.Versions["2.0.0"].License);
    }

    private static HttpPackageRegistryClient CreateClient(HttpMessageHandler handler, long npmMaxBytes = 67_108_864L)
    {
        var opts = Options.Create(new ScanningOptions
        {
            NuGetRegistrationBaseUrl = "https://nuget.test/v3/",
            NpmRegistryBaseUrl = "https://npm.test/",
            PackageHealthNpmMaxBytes = npmMaxBytes
        });
        return new HttpPackageRegistryClient(new StubFactory(handler), opts);
    }

    private static HttpResponseMessage JsonResponse(object payload) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json")
        };

    private sealed class StubFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(respond(request));
    }
}
