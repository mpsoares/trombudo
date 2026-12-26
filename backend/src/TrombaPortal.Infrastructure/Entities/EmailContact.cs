namespace TrombaPortal.Infrastructure.Entities;

/// <summary>Someone who gets every e-mail reminder. Needs no portal account.</summary>
public sealed class EmailContact
{
    public Guid Id { get; set; }
    public string Name { get; set; } = string.Empty;
    /// <summary>Unique, always stored trimmed and in lower case.</summary>
    public string Address { get; set; } = string.Empty;
    public DateTimeOffset CreatedAt { get; set; }
}
