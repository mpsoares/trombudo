namespace TrombaPortal.Infrastructure;

public interface IModuleAccess
{
    bool Allows(string? module);
}
