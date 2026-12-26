using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace TrombaOperator;

/// <param name="Version">Portal version of the company at that time. A restore needs the same one.</param>
public sealed record Backup(string Id, DateTimeOffset CreatedAt, string? Version, long Size, string Sha256);

/// <summary>The backups on the volume of the tool, one folder per company. They hold all data of a company and its encryption keys.</summary>
public sealed partial class BackupStore(string folder, TimeProvider clock)
{
    private const int Kept = 5;

    private sealed record Details(DateTimeOffset CreatedAt, string? Version, string Sha256);

    /// <summary>Every company that has backups, also a removed one.</summary>
    public IReadOnlyList<string> Companies() => !Directory.Exists(folder) ? [] :
        [.. Directory.EnumerateDirectories(folder).Select(d => Path.GetFileName(d)!).Where(name => ListOf(name).Count > 0).Order(StringComparer.Ordinal)];

    /// <summary>Newest first.</summary>
    public IReadOnlyList<Backup> ListOf(string company)
    {
        if (!CompanyName().IsMatch(company) || !Directory.Exists(Path.Combine(folder, company))) return [];
        return [.. new DirectoryInfo(Path.Combine(folder, company)).EnumerateFiles("*.tar").Select(Read).OfType<Backup>()
            .OrderByDescending(b => b.Id, StringComparer.Ordinal)];
    }

    private static Backup? Read(FileInfo file)
    {
        Details? details = null;
        try
        {
            details = JsonSerializer.Deserialize<Details>(File.ReadAllText(Path.ChangeExtension(file.FullName, ".json")));
        }
        catch (Exception ex) when (ex is IOException or JsonException)
        {
            // The backup itself can still be good, so it stays in the list.
        }
        file.Refresh();
        // Null when somebody deletes it at this moment.
        return !file.Exists ? null : new(Path.GetFileNameWithoutExtension(file.Name), details?.CreatedAt ?? file.LastWriteTimeUtc,
            details?.Version, file.Length, details?.Sha256 ?? "unknown");
    }

    /// <summary>What a stopped tool left behind. It holds data, and no list shows it.</summary>
    public void DeleteUnfinished()
    {
        if (!Directory.Exists(folder)) return;
        foreach (var file in Directory.EnumerateFiles(folder, "*.partial", SearchOption.AllDirectories)) File.Delete(file);
    }

    /// <param name="copy">Writes the backup, and returns the checksum that its source had.</param>
    public async Task SaveAsync(string company, string? version, Func<Stream, Task<string>> copy)
    {
        if (!CompanyName().IsMatch(company)) throw new ArgumentException("This is not the name of a company.", nameof(company));
        var directory = Directory.CreateDirectory(Path.Combine(folder, company)).FullName;
        // Left behind when the tool stopped during a backup.
        foreach (var old in Directory.EnumerateFiles(directory, "*.partial")) File.Delete(old);

        var now = clock.GetUtcNow();
        var path = Path.Combine(directory, $"{now:yyyyMMdd-HHmmss}.tar");
        try
        {
            string sha256;
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.ReadWrite };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            await using (var file = new FileStream(path + ".partial", options))
            {
                var expected = await copy(file);
                await file.FlushAsync();
                file.Flush(flushToDisk: true);
                // Read again from the disk, because a copy can be cut off without an error.
                file.Position = 0;
                sha256 = Convert.ToHexStringLower(await SHA256.HashDataAsync(file));
                if (sha256 != expected) throw new IOException("The copy of the backup is damaged or incomplete. It was deleted.");
            }
            await File.WriteAllTextAsync(Path.ChangeExtension(path, ".json"), JsonSerializer.Serialize(new Details(now, version, sha256)));
            File.Move(path + ".partial", path);
        }
        catch
        {
            File.Delete(path + ".partial");
            File.Delete(Path.ChangeExtension(path, ".json"));
            throw;
        }
        foreach (var backup in ListOf(company).Skip(Kept)) Delete(company, backup.Id);
    }

    /// <summary>Null when there is no such backup.</summary>
    public string? PathOf(string company, string id) =>
        // Only what the list has, so an id cannot lead out of the folder.
        ListOf(company).Any(b => b.Id == id) ? Path.Combine(folder, company, id + ".tar") : null;

    public bool Delete(string company, string id)
    {
        if (PathOf(company, id) is not { } path) return false;
        File.Delete(path);
        File.Delete(Path.ChangeExtension(path, ".json"));
        return true;
    }

    [GeneratedRegex(@"^[a-z0-9][a-z0-9-]*\z")]
    private static partial Regex CompanyName();
}
