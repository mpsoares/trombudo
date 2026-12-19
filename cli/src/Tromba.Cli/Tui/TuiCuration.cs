using Tromba.Config;
using Tromba.Engine;
using Tromba.Model;

namespace Tromba.Cli.Tui;

public sealed partial class TuiApp
{
    private static readonly string[] CurateFields = ["Package", "Version", "License ID", "Tier", "Reason", "Author", "Reference", "Review by YYYY-MM-DD", "Expires YYYY-MM-DD"];
    private static readonly string[] CurateHints =
    [
        "nuget:<name> or npm:<name>; * matches the rest of the name, e.g. npm:@acme/* or nuget:Acme.*",
        "Exact version, or a numeric prefix ending in .* such as 1.2.*",
        "One SPDX id (MIT, Apache-2.0, BSD-3-Clause) or LicenseRef-<Name> for custom or commercial terms",
        "←/→: auto keeps the built-in or catalog tier. Pick one to classify a LicenseRef or unlisted id",
        "Evidence you checked, e.g. LICENSE.txt in the package, vendor EULA, signed contract",
        "Who reviewed it (name or handle). Required for packages that declare UNLICENSED or SEE LICENSE",
        "Link or ticket backing the review (URL, PO, issue). Required with Author for those packages",
        "Optional YYYY-MM-DD: the rule is flagged for re-review after this date",
        "Optional YYYY-MM-DD: the rule stops applying after this date",
    ];
    private const int TierField = 3;
    private static readonly string[] TierChoices = ["", LicenseTiers.Permissive, LicenseTiers.WeakCopyleft, LicenseTiers.StrongCopyleft, LicenseTiers.Proprietary];
    private readonly string[] _curateValues = new string[CurateFields.Length];
    private int _curateFocus;
    private LicenseInventoryItem? _curateItem;
    private LicensesCommand.SuggestedOverride? _curateSuggestion;
    private string? _curateError;
    private int _curateScroll;
    private sealed record Preview(string Settings, string Text, string Mode, string Verdict, string Impact);
    private Preview? _preview;

    private void OpenCuration()
    {
        if (SelectedItem() is not LicenseInventoryItem item) return;
        if (!LicenseTiers.IsUnknownMarker(item.License))
        {
            OpenTierEditForItem(item);
            return;
        }
        _curateItem = item;
        Array.Fill(_curateValues, "");
        // Prefill the suggested rule (vendor prefix + major.minor family, as --suggest-overrides groups it); edit to narrow.
        _curateSuggestion = LicensesCommand.SuggestOverrides(UnresolvedLicenses()).First(r => r.Members.Contains(item));
        _curateValues[0] = _curateSuggestion.Package;
        _curateValues[1] = _curateSuggestion.Version;
        _curateFocus = 2;
        _curateError = null;
        _preview = null;
        _editing = null;
        Screen = TuiScreen.Curate;
    }

    private void CurateKey(ConsoleKeyInfo k)
    {
        if (k.Key == ConsoleKey.Escape)
        {
            if (_preview is null) Screen = TuiScreen.Results;
            _preview = null;
            return;
        }
        if (k.Key == ConsoleKey.Enter || (IsSave(k) && _preview is null))
        {
            PreviewOrSave();
            return;
        }
        if (_preview is not null)
        {
            switch (k.Key)
            {
                case ConsoleKey.UpArrow: _curateScroll = Math.Max(0, _curateScroll - 1); break;
                case ConsoleKey.DownArrow: _curateScroll++; break;
                case ConsoleKey.PageUp: _curateScroll = Math.Max(0, _curateScroll - _viewportRows); break;
                case ConsoleKey.PageDown: _curateScroll += _viewportRows; break;
                case ConsoleKey.Home: _curateScroll = 0; break;
            }
            return;
        }
        _curateError = null;
        var count = CurateFields.Length;
        if (k.Key == ConsoleKey.UpArrow || (k.Key == ConsoleKey.Tab && k.Modifiers.HasFlag(ConsoleModifiers.Shift)))
            _curateFocus = (_curateFocus + count - 1) % count;
        else if (k.Key is ConsoleKey.Tab or ConsoleKey.DownArrow)
            _curateFocus = (_curateFocus + 1) % count;
        else if (_curateFocus == TierField)
        {
            if (k.Key is ConsoleKey.LeftArrow or ConsoleKey.RightArrow or ConsoleKey.Spacebar)
            {
                var step = k.Key == ConsoleKey.LeftArrow ? TierChoices.Length - 1 : 1;
                _curateValues[TierField] = TierChoices[(Array.IndexOf(TierChoices, _curateValues[TierField]) + step) % TierChoices.Length];
            }
        }
        else
            _curateValues[_curateFocus] = Edit(CurateFields[_curateFocus], _curateValues[_curateFocus], k);
    }

    private void PreviewOrSave()
    {
        var item = _curateItem!;
        var path = CatalogPath();
        string? Value(int i) => _curateValues[i].Trim() is { Length: > 0 } v ? v : null;
        try
        {
            var rule = new LicenseOverride(Value(0) ?? $"{item.Ecosystem}:{item.Name}", Value(2) ?? "", Value(4) ?? "", Value(1) ?? item.ResolvedVersion,
                item.License.Equals("UNKNOWN", StringComparison.OrdinalIgnoreCase) ? "unknown-only" : "always",
                Value(5), Value(6), Value(7), Value(8));
            var anchor = ProjectAnchor();
            var previous = ReloadForEdit(path, true).Licenses;
            var editor = YamlEditor.LoadCompanion(path, "licenses");
            editor.AppendLicenseOverride(rule, catalog: true);
            if (Value(TierField) is { } tier)
            {
                // A tier classifies the license id for every package that uses it; allow adding unknown or updating custom catalog tiers,
                // while keeping built-in SPDX remaps guarded (use T on Licenses to explicitly remap a known SPDX license).
                var customTiers = (previous.Tiers ?? []).ToDictionary(t => t.Key.Trim(), t => t.Value, StringComparer.OrdinalIgnoreCase);
                var current = LicenseTiers.Classify(rule.License, customTiers);
                var isCustomInCatalog = customTiers.ContainsKey(rule.License.Trim());
                if (current != LicenseTiers.Unknown && current != tier && !isCustomInCatalog)
                    throw new ConfigException($"{rule.License} is already {current}. Press T on Licenses or edit licenses.tiers to remap it.");
                if (current == LicenseTiers.Unknown || isCustomInCatalog) editor.Set(["tiers", rule.License], tier);
            }
            var text = editor.ToString();
            var settings = File.Exists(anchor) ? File.ReadAllText(anchor) : "";
            var config = RepoConfig.ParseFile(settings, anchor, skipCatalog: true);
            config.ApplyCatalog(text, previous.OverridesFile ?? RepoConfig.CatalogName);
            var opts = ProfileOptions();
            ConfigMerger.Apply(opts, config, anchor);
            if (!opts.Licenses) throw new ConfigException("License scanning is disabled. Rescan before curating.");
            // Replay detected licenses of every unresolved package with the active CLI policy, without mutating live occurrences.
            var candidates = UnresolvedLicenses();
            var replay = candidates.Select(p => new PackageOccurrence
            {
                Name = p.Name, Ecosystem = p.Ecosystem, ResolvedVersion = p.ResolvedVersion,
                RawLicense = p.License, IsDev = p.IsDev, DependencyContext = p.Relationship,
                ProjectPath = "", InventoryPath = "", Context = "",
            }).ToList();
            var now = _clock();
            LicenseSummary Evaluate(LicenseConfig cfg) => LicenseInventory.Build(replay, opts.FailOnLicense,
                opts.IgnoreDevInPolicy || (opts.FilterAffectsPolicy && opts.ProdOnly), cfg, opts.DenyLicenses, opts.AllowLicenses, now);
            static bool Same(LicenseInventoryItem a, LicenseInventoryItem b) =>
                a.Ecosystem == b.Ecosystem && a.Name == b.Name && a.ResolvedVersion == b.ResolvedVersion;
            var before = Evaluate(previous);
            var result = Evaluate(config.Licenses);
            var updated = result.Packages.Single(p => Same(p, item));
            if (updated.Curation?.Status != "curated" || updated.License != rule.License)
                throw new ConfigException($"Rule cannot apply to {item.Name} {item.ResolvedVersion} ({updated.Curation?.Status}). Review the package, version and dates.");
            var covered = result.Packages.Where(p => p.Curation?.Status == "curated" && p.License == rule.License
                && before.Packages.Single(b => Same(b, p)).Curation?.Status != "curated").ToList();
            var violations = result.PolicyViolations?.Where(v => covered.Any(p => p.Ecosystem == v.Ecosystem && p.Name == v.Package && p.ResolvedVersion == v.ResolvedVersion)).ToList() ?? [];
            var verdict = violations.FirstOrDefault()?.Reason
                ?? (updated.Allowed ? "excepted" : updated.PolicyExcluded ? "excluded" :
                    opts.FailOnLicense.Count + opts.DenyLicenses.Count == 0 ? "informational" : "compliant");
            var blockedBefore = before.PolicyViolations?.Any(v => v.Ecosystem == item.Ecosystem && v.Package == item.Name && v.ResolvedVersion == item.ResolvedVersion) == true;
            var projects = candidates.Where(p => covered.Any(c => Same(c, p))).SelectMany(p => p.Projects ?? []).Distinct(StringComparer.Ordinal).Count();
            var preview = new Preview(settings, text, rule.When, violations.Count > 0 ? "BLOCK" : verdict,
                $"{covered.Count} {(covered.Count == 1 ? "package" : "packages")} in {projects} {(projects == 1 ? "project" : "projects")} | {updated.Tier} | {(blockedBefore ? "violation" : "no violation")} -> {verdict}");
            if (_preview is null)
            {
                _curateError = null;
                _curateScroll = 0;
                _preview = preview;
                return;
            }
            if (_preview != preview) throw new ConfigException("Config or policy changed. Preview again before saving.");
            editor.SaveCatalog(path);
            _preview = null;
            StartScan();
        }
        catch (Exception ex) when (ex is UsageException or ConfigException or YamlException or IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            _preview = null;
            _curateError = ex.Message;
        }
    }

    private string RenderCurate(List<string> body, int width, int bodyHeight)
    {
        var item = _curateItem!;
        var package = $"{S(item.Ecosystem)}:{S(item.Name)}@{S(item.ResolvedVersion)}  ({S(item.License)})";
        if (_preview is { } preview)
        {
            // Keep the scope of the override and policy verdict visible while reviewing long values.
            body.Add("Mode: " + (preview.Mode == "always" ? _theme.Warn(preview.Mode) : _theme.Bold(preview.Mode)));
            body.Add("Policy " + (preview.Verdict == "BLOCK" ? _theme.Error(preview.Verdict) : _theme.Bold(preview.Verdict)));
            var lines = new List<string>();
            Wrap(_theme.Bold(package), width, lines);
            Wrap("Rule: " + S(_curateValues[0]) + " " + S(_curateValues[1]), width, lines);
            Wrap("License: " + S(_curateValues[2]), width, lines);
            Wrap(S(preview.Impact), width, lines);
            Wrap("Catalog: " + S(CatalogPath()), width, lines);
            for (var i = TierField; i < CurateFields.Length; ++i)
                if (!string.IsNullOrWhiteSpace(_curateValues[i]))
                    Wrap(CurateFields[i] + ": " + S(_curateValues[i]), width, lines);
            _viewportRows = bodyHeight - body.Count;
            _curateScroll = Math.Clamp(_curateScroll, 0, Math.Max(0, lines.Count - _viewportRows));
            body.AddRange(lines.Skip(_curateScroll).Take(_viewportRows));
            return lines.Count > _viewportRows
                ? _theme.Accent($"Scroll {_curateScroll + 1}-{_curateScroll + _viewportRows}/{lines.Count}")
                : _theme.Dim("Saving starts a new scan.");
        }

        body.Add(_theme.Bold("  " + package));
        body.Add("  Catalog: " + PathTail(CatalogPath(), width - 10));
        if (bodyHeight >= 9) body.Add(item.License.Equals("UNKNOWN", StringComparison.OrdinalIgnoreCase)
            ? _curateSuggestion is { Members.Count: > 1 } family
                ? $"  Suggested rule covers {family.Members.Count} unresolved packages. Narrow Package/Version to limit it."
                : "  License ID and reason required."
            : "  Verified override (always): exact version. Also provide author and reference.");
        var firstField = body.Count;
        for (var i = 0; i < CurateFields.Length; ++i)
        {
            var focused = i == _curateFocus;
            var row = i == TierField
                ? ReviewField(CurateFields[i], $"‹ {(_curateValues[i].Length == 0 ? "auto" : _curateValues[i])} ›", false, width)
                : ReviewField(CurateFields[i], _curateValues[i], focused, width);
            body.Add(focused ? _theme.Reverse(row) : row);
        }
        KeepFocusedField(body, firstField, _curateFocus, bodyHeight);
        return _curateError is null ? _theme.Dim(CurateHints[_curateFocus]) : _theme.Error(S(_curateError));
    }

    private List<LicenseInventoryItem> UnresolvedLicenses() =>
        Outcome?.Report.Licenses?.Packages.Where(p => LicenseTiers.IsUnknownMarker(p.License)).ToList() ?? [];
}
