using System.Security.Claims;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Security;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class AuditorAreasTests
{
    [Theory]
    [InlineData("Dev", false, false, false)]
    [InlineData("LicenseAuditor", false, true, false)]
    [InlineData("AppSecAuditor", true, false, false)]
    [InlineData("Auditor", true, true, true)]
    [InlineData("Admin", true, true, true)]
    [InlineData("Pipeline", false, false, false)]
    [InlineData("LicenseAuditor,AppSecAuditor", true, true, true)]
    public void ARoleDecidesOnlyInItsArea(string roles, bool cve, bool license, bool package)
    {
        var user = new ClaimsPrincipal(new ClaimsIdentity(roles.Split(',').Select(r => new Claim(ClaimTypes.Role, r)), "test"));

        Assert.Equal(cve, user.CanDecideAppSec());
        Assert.Equal(license, user.CanDecideLicenses());
        Assert.Equal(cve, user.CanDecide(SuppressionTargetType.Cve));
        Assert.Equal(license, user.CanDecide(SuppressionTargetType.License));
        Assert.Equal(package, user.CanDecide(SuppressionTargetType.Package));
    }

    [Fact]
    public void AStoredRole_DecidesAsItsSignedInUser()
    {
        foreach (var role in Enum.GetValues<UserRole>())
        {
            var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Role, role.ToString())], "test"));
            Assert.Equal(user.CanDecideLicenses(), role.CanDecideLicenses());
            Assert.Equal(user.CanDecideAppSec(), role.CanDecideAppSec());
            foreach (var type in Enum.GetValues<SuppressionTargetType>()) Assert.Equal(user.CanDecide(type), role.CanDecide(type));
        }
    }

    [Fact]
    public void EveryRoleFitsItsColumn_AndCanSignIn()
    {
        foreach (var role in Enum.GetNames<UserRole>())
        {
            Assert.InRange(role.Length, 1, 16);
            Assert.Contains(role, AuthRoles.UserRoles);
        }
        Assert.Equal(Enum.GetNames<UserRole>().Length, AuthRoles.UserRoles.Count);
    }
}
