namespace Tromba.Discovery;

// Reuse the scanner's component rules without scanning inventories or traversing solution files.
public static partial class ComponentDiscovery
{
    internal static (string Kind, bool Production) ReviewComponent(string root, string path, bool inspectManifest = true)
    {
        var kind = DetectKind(path);
        string? file = null;
        if (inspectManifest)
        {
            file = root;
            foreach (var part in path.Split('/'))
            {
                if (part is "" or "." or ".." || part.Contains('\\') || Path.IsPathRooted(part)) return (kind, false);
                file = Path.Combine(file, part);
                if (!Path.Exists(file) || (File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0)
                {
                    file = null;
                    break;
                }
            }
        }
        return (kind, Classify(path, kind, file, false).Classification == "production");
    }
}
