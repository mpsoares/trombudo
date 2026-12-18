using Tromba.Config;
using Tromba.Engine;
using Tromba.Model;

namespace Tromba.Cli.Tui;

public sealed partial class TuiApp
{
    private static readonly string[] EditableTiers =
    [
        LicenseTiers.Permissive,
        LicenseTiers.WeakCopyleft,
        LicenseTiers.StrongCopyleft,
        LicenseTiers.Proprietary,
    ];

    private sealed record TierEntry(string LicenseId, string CurrentTier, bool InCatalog, int PackageCount);
    private sealed record TierPreview(string LicenseId, string OldTier, string NewTier, string Impact, string Verdict);

    private List<TierEntry> _tierEntries = [];
    private int _tierCursor;
    private int _tierScroll;
    private bool _tierEditing;
    private bool _tierOpenedDirectly;
    private int _tierFocus; // 0 = License ID, 1 = Tier
    private string _tierLicenseId = "";
    private int _tierChoiceIndex;
    private string? _tierError;
    private TierPreview? _tierPreview;

    private void OpenTiers()
    {
        if (Outcome?.Report.Licenses is null) return;
        RefreshTierEntries();
        _tierCursor = 0;
        _tierScroll = 0;
        _tierEditing = false;
        _tierOpenedDirectly = false;
        _tierPreview = null;
        _tierError = null;
        _editing = null;
        Screen = TuiScreen.Tiers;
    }

    private void OpenTierEditForItem(LicenseInventoryItem item)
    {
        RefreshTierEntries();
        var id = PickLicenseTokenForTier(item.License);
        StartTierEdit(id, openedDirectly: true);
        Screen = TuiScreen.Tiers;
    }

    private string PickLicenseTokenForTier(string expression)
    {
        var customTiers = (LastOptions?.LicenseConfig?.Tiers ?? [])
            .ToDictionary(t => t.Key.Trim(), t => t.Value, StringComparer.OrdinalIgnoreCase);
        var tokens = expression
            .Split([" AND ", " OR ", "(", ")"], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            .Where(t => !LicenseTiers.IsUnknownMarker(t))
            .ToList();
        var unknown = tokens.FirstOrDefault(t => LicenseTiers.Classify(t, customTiers) == LicenseTiers.Unknown);
        return unknown ?? tokens.FirstOrDefault() ?? expression.Trim();
    }

    private void RefreshTierEntries()
    {
        var map = new Dictionary<string, (string Tier, bool InCatalog, int Count)>(StringComparer.OrdinalIgnoreCase);
        var catalogTiers = LastOptions?.LicenseConfig?.Tiers ?? [];
        var customDict = catalogTiers.ToDictionary(t => t.Key.Trim(), t => t.Value.Trim().ToLowerInvariant(), StringComparer.OrdinalIgnoreCase);

        foreach (var (id, tier) in catalogTiers)
        {
            var trimmed = id.Trim();
            if (trimmed.Length > 0) map[trimmed] = (tier.Trim().ToLowerInvariant(), true, 0);
        }

        foreach (var pkg in Outcome?.Report.Licenses?.Packages ?? [])
        {
            if (LicenseTiers.IsUnknownMarker(pkg.License)) continue;
            var tokens = pkg.License.Split([" AND ", " OR ", "(", ")"], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
            foreach (var token in tokens.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (LicenseTiers.IsUnknownMarker(token)) continue;
                var tier = LicenseTiers.Classify(token, customDict);
                if (map.TryGetValue(token, out var existing))
                {
                    map[token] = (existing.Tier, existing.InCatalog, existing.Count + 1);
                }
                else if (tier == LicenseTiers.Unknown)
                {
                    map[token] = (LicenseTiers.Unknown, false, 1);
                }
            }
        }

        _tierEntries = map
            .Select(kv => new TierEntry(kv.Key, kv.Value.Tier, kv.Value.InCatalog, kv.Value.Count))
            .OrderBy(e => e.InCatalog ? 1 : 0) // unclassified inventory ids first
            .ThenByDescending(e => e.PackageCount)
            .ThenBy(e => e.LicenseId, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private void StartTierEdit(string licenseId, bool openedDirectly)
    {
        _tierEditing = true;
        _tierOpenedDirectly = openedDirectly;
        _tierLicenseId = licenseId.Trim();
        var customDict = (LastOptions?.LicenseConfig?.Tiers ?? [])
            .ToDictionary(t => t.Key.Trim(), t => t.Value.Trim().ToLowerInvariant(), StringComparer.OrdinalIgnoreCase);
        var current = _tierLicenseId.Length > 0 ? LicenseTiers.Classify(_tierLicenseId, customDict) : LicenseTiers.Unknown;
        var idx = Array.IndexOf(EditableTiers, current);
        _tierChoiceIndex = idx >= 0 ? idx : 0;
        _tierFocus = _tierLicenseId.Length > 0 ? 1 : 0;
        _tierPreview = null;
        _tierError = null;
        _editing = null;
    }

    private void TiersKey(ConsoleKeyInfo k)
    {
        if (k.Key == ConsoleKey.Escape)
        {
            if (_tierPreview is not null)
            {
                _tierPreview = null;
                return;
            }

            if (_tierEditing && !_tierOpenedDirectly)
            {
                _tierEditing = false;
                _tierError = null;
                return;
            }

            Screen = TuiScreen.Results;
            return;
        }

        if (!_tierEditing)
        {
            var totalRows = _tierEntries.Count + 1; // last row: [ + Add license tier ]
            switch (k.Key)
            {
                case ConsoleKey.UpArrow:
                    _tierCursor = (_tierCursor - 1 + totalRows) % totalRows;
                    return;
                case ConsoleKey.DownArrow:
                    _tierCursor = (_tierCursor + 1) % totalRows;
                    return;
                case ConsoleKey.Home:
                    _tierCursor = 0;
                    return;
                case ConsoleKey.End:
                    _tierCursor = totalRows - 1;
                    return;
                case ConsoleKey.Enter:
                    if (_tierCursor < _tierEntries.Count)
                        StartTierEdit(_tierEntries[_tierCursor].LicenseId, openedDirectly: false);
                    else
                        StartTierEdit("", openedDirectly: false);
                    return;
            }

            if (k.KeyChar is 'a' or 'n')
            {
                StartTierEdit("", openedDirectly: false);
            }

            return;
        }

        if (k.Key == ConsoleKey.Enter || (IsSave(k) && _tierPreview is null))
        {
            PreviewOrSaveTier();
            return;
        }

        if (_tierPreview is not null)
        {
            return;
        }

        _tierError = null;
        if (k.Key is ConsoleKey.Tab or ConsoleKey.UpArrow or ConsoleKey.DownArrow)
        {
            _tierFocus = (_tierFocus + 1) % 2;
            return;
        }

        if (_tierFocus == 1)
        {
            if (k.Key is ConsoleKey.LeftArrow or ConsoleKey.RightArrow or ConsoleKey.Spacebar)
            {
                var step = k.Key == ConsoleKey.LeftArrow ? EditableTiers.Length - 1 : 1;
                _tierChoiceIndex = (_tierChoiceIndex + step) % EditableTiers.Length;
            }

            return;
        }

        _tierLicenseId = Edit("tier-id", _tierLicenseId, k);
    }

    private void PreviewOrSaveTier()
    {
        var id = _tierLicenseId.Trim();
        if (id.Length == 0)
        {
            _tierError = "License ID is required (e.g. LicenseRef-DevExpress or MS-NET-LIBRARY).";
            return;
        }

        if (LicenseTiers.IsUnknownMarker(id))
        {
            _tierError = $"\"{id}\" is an unknown marker, not a license identifier.";
            return;
        }

        if (LicensePolicy.ValidateId(id) is { } idErr)
        {
            _tierError = $"invalid license id \"{id}\": {idErr}";
            return;
        }

        var tier = EditableTiers[_tierChoiceIndex];
        var path = CatalogPath();
        try
        {
            var anchor = ProjectAnchor();
            var previous = ReloadForEdit(path, true).Licenses;
            var customBefore = (previous.Tiers ?? []).ToDictionary(t => t.Key.Trim(), t => t.Value.Trim().ToLowerInvariant(), StringComparer.OrdinalIgnoreCase);
            var oldTier = LicenseTiers.Classify(id, customBefore);

            var editor = YamlEditor.LoadCompanion(path, "licenses");
            editor.Set(["tiers", id], tier);
            var text = editor.ToString();
            var settings = File.Exists(anchor) ? File.ReadAllText(anchor) : "";
            var config = RepoConfig.ParseFile(settings, anchor, skipCatalog: true);
            config.ApplyCatalog(text, previous.OverridesFile ?? RepoConfig.CatalogName);
            var opts = ProfileOptions();
            ConfigMerger.Apply(opts, config, anchor);

            var now = _clock();
            LicenseSummary Evaluate(LicenseConfig cfg) => LicenseInventory.Build(
                Outcome!.Occurrences,
                opts.FailOnLicense,
                opts.IgnoreDevInPolicy || (opts.FilterAffectsPolicy && opts.ProdOnly),
                cfg,
                opts.DenyLicenses,
                opts.AllowLicenses,
                now);
            var before = Evaluate(previous);
            var after = Evaluate(config.Licenses);

            static bool UsesToken(string license, string token) =>
                license.Split([" AND ", " OR ", "(", ")"], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
                    .Any(t => t.Equals(token, StringComparison.OrdinalIgnoreCase));

            var affected = after.Packages.Where(p => UsesToken(p.License, id)).ToList();
            var beforeViol = before.PolicyViolations?.Count ?? 0;
            var afterViol = after.PolicyViolations?.Count ?? 0;
            var verdict = afterViol > 0 ? $"{afterViol} violation(s)" : opts.FailOnLicense.Count + opts.DenyLicenses.Count == 0 ? "informational" : "compliant";
            var impact = $"{affected.Count} {(affected.Count == 1 ? "package" : "packages")} using {id} | tier {oldTier} -> {tier} | policy {beforeViol} -> {afterViol} violation(s)";
            var preview = new TierPreview(id, oldTier, tier, impact, verdict);

            if (_tierPreview is null)
            {
                _tierError = null;
                _tierPreview = preview;
                return;
            }

            if (_tierPreview != preview)
                throw new ConfigException("Config or policy changed. Preview again before saving.");

            editor.SaveCatalog(path);
            _tierPreview = null;
            _tierEditing = false;
            StartScan();
        }
        catch (Exception ex) when (ex is UsageException or ConfigException or YamlException or IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            _tierPreview = null;
            _tierError = ex.Message;
        }
    }

    private string RenderTiers(List<string> body, int width, int bodyHeight)
    {
        if (_tierPreview is { } preview)
        {
            body.Add(_theme.Bold("  Confirm license tier change"));
            body.Add("");
            body.Add($"  Catalog:  {PathTail(CatalogPath(), width - 12)}");
            body.Add($"  Entry:    {_theme.Accent($"{S(preview.LicenseId)}: {S(preview.NewTier)}")}");
            if (preview.OldTier != LicenseTiers.Unknown && preview.OldTier != preview.NewTier)
                body.Add(_theme.Warn($"  Remaps existing tier {S(preview.OldTier)} -> {S(preview.NewTier)} for every package using {S(preview.LicenseId)}."));
            var wrapped = new List<string>();
            Wrap("  " + S(preview.Impact), width, wrapped);
            body.AddRange(wrapped);
            return _theme.Dim("Enter saves to catalog and rescans; Esc returns to edit.");
        }

        if (_tierEditing)
        {
            body.Add(_theme.Bold("  Add or edit license tier"));
            body.Add("  Catalog: " + PathTail(CatalogPath(), width - 10));
            body.Add("");
            var idRow = ReviewField("License ID", _tierLicenseId, _tierFocus == 0, width);
            body.Add(_tierFocus == 0 ? _theme.Reverse(idRow) : idRow);
            var tierRow = ReviewField("Tier", $"‹ {EditableTiers[_tierChoiceIndex]} ›", false, width);
            body.Add(_tierFocus == 1 ? _theme.Reverse(tierRow) : tierRow);
            body.Add("");
            body.Add(_theme.Dim("  Examples: LicenseRef-DevExpress: proprietary · MS-NET-LIBRARY: permissive"));
            return _tierError is not null
                ? _theme.Error(S(_tierError))
                : _tierFocus == 0
                    ? _theme.Dim("SPDX id or LicenseRef-<Name> (e.g. LicenseRef-DevExpress, MS-NET-LIBRARY)")
                    : _theme.Dim("←/→ or Space to pick tier; Enter to preview impact");
        }

        body.Add(_theme.Bold("  License tiers") + _theme.Dim("  (" + PathTail(CatalogPath(), Math.Max(16, width - 20)) + ")"));
        body.Add(_theme.Dim("  Classify custom or unknown license IDs into tiers in .tromba/licenses.yaml."));
        body.Add("");
        body.Add(_theme.Bold($"   {"LICENSE ID",-34} {"TIER",-18} {"SOURCE",-10} PACKAGES"));

        var totalRows = _tierEntries.Count + 1;
        var available = Math.Max(1, bodyHeight - body.Count);
        _tierCursor = Math.Clamp(_tierCursor, 0, totalRows - 1);
        if (_tierCursor < _tierScroll) _tierScroll = _tierCursor;
        if (_tierCursor >= _tierScroll + available) _tierScroll = _tierCursor - available + 1;
        _tierScroll = Math.Max(0, Math.Min(_tierScroll, Math.Max(0, totalRows - available)));

        for (var i = _tierScroll; i < Math.Min(_tierScroll + available, totalRows); i++)
        {
            string line;
            if (i < _tierEntries.Count)
            {
                var e = _tierEntries[i];
                var src = e.InCatalog ? "catalog" : "unclassified";
                line = $"   {Pad(S(e.LicenseId), 34)} {LicenseTier(e.CurrentTier, 18)} {Pad(src, 10)} {e.PackageCount}";
                body.Add(i == _tierCursor ? Selection(Ansi.Strip(line)[2..], width) : line);
            }
            else
            {
                var addLabel = " [ + Add license tier ]";
                body.Add(i == _tierCursor ? Selection(addLabel.TrimStart(), width) : "  " + _theme.Accent(addLabel));
            }
        }

        return _tierEntries.Count == 0
            ? _theme.Dim("No custom or unknown-tier license IDs yet. Press Enter or 'a' to add one.")
            : _theme.Dim("Enter edits selected tier · 'a' adds a new license ID · Esc returns to Licenses.");
    }
}
