using System.Text.Json;

namespace TrombaPortal.Infrastructure;

public interface IAiSpend
{
    bool Reserve(string workload, string model, string system, string message, int maxOutput, out Guid? id);
    void Settle(Guid id, JsonElement usage);
}
