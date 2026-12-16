using TrombaPortal.Infrastructure.Security;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class ApiKeyHasherTests
{
    [Fact]
    public void Hash_IsDeterministicLowercaseSha256Hex()
    {
        var hash1 = ApiKeyHasher.Hash("trmb_test_secret_key");
        var hash2 = ApiKeyHasher.Hash("trmb_test_secret_key");

        Assert.Equal(64, hash1.Length);
        Assert.Equal(hash1, hash2);
        Assert.Equal(hash1.ToLowerInvariant(), hash1);
    }

    [Fact]
    public void Generate_ReturnsPrefixedKeyAndMatchingHash()
    {
        var (rawKey1, prefix1, hash1) = ApiKeyHasher.Generate();
        var (rawKey2, _, hash2) = ApiKeyHasher.Generate();

        Assert.StartsWith("trmb_", rawKey1);
        Assert.StartsWith(prefix1, rawKey1);
        Assert.Equal(ApiKeyHasher.Hash(rawKey1), hash1);
        Assert.NotEqual(rawKey1, rawKey2);
        Assert.NotEqual(hash1, hash2);
    }
}
