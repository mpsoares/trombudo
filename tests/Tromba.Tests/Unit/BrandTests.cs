using Tromba.Render;

namespace Tromba.Tests.Unit;

public sealed class BrandTests
{
    [Fact]
    public void Embedded_icon_matches_the_brand_asset()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "assets", "brand", "tromba-icon.svg")))
        {
            dir = dir.Parent;
        }

        Assert.NotNull(dir);
        var asset = File.ReadAllText(Path.Combine(dir.FullName, "assets", "brand", "tromba-icon.svg")).ReplaceLineEndings("").Trim();
        Assert.Equal(Brand.IconSvg, asset);
    }

    [Fact]
    public void Header_icon_is_sized_and_decorative()
    {
        var svg = Brand.HeaderIcon(32);
        Assert.StartsWith("<svg width=\"32\" height=\"32\" aria-hidden=\"true\"", svg, StringComparison.Ordinal);
        Assert.Contains("viewBox=\"0 0 64 64\"", svg, StringComparison.Ordinal);
        Assert.StartsWith("<link rel=\"icon\" type=\"image/svg+xml\" href=\"data:image/svg+xml;base64,", Brand.FaviconLink, StringComparison.Ordinal);
    }
}
