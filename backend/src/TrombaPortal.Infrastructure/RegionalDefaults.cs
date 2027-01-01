using System.Text.Json.Serialization;

namespace TrombaPortal.Infrastructure;

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record VerifiedRegions(string? Hosting = null, string? Backup = null, string? AiProcessing = null)
{
    public bool Valid() => new[] { Hosting, Backup, AiProcessing }.All(value =>
        value == null || value.Length is > 0 and <= 64 && value.Trim() == value &&
        value.All(c => char.IsLetterOrDigit(c) || " ._()-".Contains(c)));
}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record RegionalDefaults(string Language, string TimeZone, string Currency)
{
    public bool Valid() => Language is "en-GB" or "pt-PT" && Currency is "EUR" or "GBP" or "USD" &&
        TimeZone is { Length: > 0 and <= 100 } && (TimeZone == "UTC" ||
        TimeZoneInfo.TryConvertIanaIdToWindowsId(TimeZone, out _) &&
        TimeZoneInfo.TryFindSystemTimeZoneById(TimeZone, out _));

    public static RegionalDefaults Default { get; } = new("en-GB", "UTC", "EUR");

    public string Text(string english, string portuguese) => Language == "pt-PT" ? portuguese : english;

    public string Timestamp(DateTimeOffset instant)
    {
        var local = TimeZoneInfo.ConvertTime(instant, TimeZoneInfo.FindSystemTimeZoneById(TimeZone));
        return local.ToString("g", System.Globalization.CultureInfo.GetCultureInfo(Language))
            + (TimeZone == "UTC" ? " UTC" : $" {TimeZone} ({local:zzz})");
    }
}

public interface IRegionalSettings
{
    RegionalDefaults? Locale { get; }
}
