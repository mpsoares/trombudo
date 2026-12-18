using Tromba.Config;
using Tromba.Discovery;
using Tromba.Engine;
using Tromba.Model;
using Tromba.Scanning;

namespace Tromba.Cli.Tui;

public sealed partial class TuiApp
{
    private enum Profile { Quick, Production, Ci, Licenses, Feeds, Audit, Custom }

    private static readonly string[] ProfileNames =
    [
        "Quick scan",
        "Production triage",
        "CI policy",
        "Licenses only",
        "Private feeds",
        "Decision audit",
        "Custom",
    ];

    private sealed record ProfileConfigEntry(string Id, string Label, string Section, FieldKind Kind, string Hint, int? FormIndex);

    private static readonly HashSet<string> LicenseProfileFieldIds = new(StringComparer.Ordinal)
    {
        ConfigForm.Target,
        "ecosystem",
        "allow-restore",
        "config",
        "prod-only",
        "exclude-test-projects",
        "direct-only",
        "fail-on-license",
        "deny-license",
        "allow-license",
        "ignore-dev-in-policy",
        "exclude-path",
        "exclude-package",
        ConfigForm.Run,
    };

    private static readonly HashSet<string> FeedProfileFieldIds = new(StringComparer.Ordinal)
    {
        ConfigForm.Target,
        "config",
        "exclude-path",
        "baseline",
        ConfigForm.Run,
    };

    private Profile _profile;
    private bool _advanced;
    private int _entryRow;
    private int _profileCursor;
    private bool Compact => !_advanced && Form.Cursor == 0;
    private string? _previewTarget;
    private string _manifestHint = "";

    public bool CanSaveConfig => _profile is Profile.Quick or Profile.Production or Profile.Ci or Profile.Custom;

    private string RunButtonLabel() => _profile switch
    {
        Profile.Licenses => "[ Run license audit ]",
        Profile.Feeds => "[ Check private feeds ]",
        Profile.Audit => "[ Run decision audit ]",
        _ => "[ Run scan ]",
    };

    private List<ProfileConfigEntry> VisibleConfigEntries()
    {
        if (_profile == Profile.Audit)
        {
            ProfileConfigEntry FromForm(string id)
            {
                var idx = ConfigForm.Fields.Select((f, i) => (f, i)).Single(x => x.f.Id == id).i;
                var f = ConfigForm.Fields[idx];
                return new(f.Id, f.Label, f.Section == "Scan" ? "Audit" : f.Section, f.Kind, f.Hint, idx);
            }

            return
            [
                FromForm(ConfigForm.Target),
                new("audit-scope", "Decision scope", "Audit", FieldKind.Choice, "all, licenses, or suppressions (run-only)", null),
                FromForm("ecosystem"),
                FromForm("exclude-path"),
                FromForm("config"),
                new("audit-fail-on-expired", "Fail on expired", "Audit", FieldKind.Bool, "exit 1 if any decision is expired or past review (run-only)", null),
                new(ConfigForm.Run, RunButtonLabel(), "", FieldKind.Button, "", null),
            ];
        }

        if (_profile is Profile.Licenses or Profile.Feeds)
        {
            var allowed = _profile == Profile.Licenses ? LicenseProfileFieldIds : FeedProfileFieldIds;
            var list = new List<ProfileConfigEntry>();
            for (var i = 0; i < ConfigForm.Fields.Count; i++)
            {
                var f = ConfigForm.Fields[i];
                if (!allowed.Contains(f.Id)) continue;
                var label = f.Kind == FieldKind.Button ? RunButtonLabel() : f.Label;
                list.Add(new(f.Id, label, f.Section, f.Kind, f.Hint, i));
            }
            return list;
        }

        return ConfigForm.Fields
            .Select((f, i) => new ProfileConfigEntry(f.Id, f.Label, f.Section, f.Kind, f.Hint, i))
            .ToList();
    }

    private bool UsesFilteredConfig => _profile is Profile.Licenses or Profile.Feeds or Profile.Audit;

    private ProfileConfigEntry FocusedConfigEntry()
    {
        var entries = VisibleConfigEntries();
        if (!UsesFilteredConfig)
        {
            var idx = Math.Clamp(Form.Cursor, 0, entries.Count - 1);
            return entries[idx];
        }

        _profileCursor = Math.Clamp(_profileCursor, 0, entries.Count - 1);
        return entries[_profileCursor];
    }

    private void MoveConfigCursor(int delta)
    {
        var entries = VisibleConfigEntries();
        if (!UsesFilteredConfig)
        {
            Form.Cursor = (Form.Cursor + delta + entries.Count) % entries.Count;
            return;
        }

        _profileCursor = (_profileCursor + delta + entries.Count) % entries.Count;
        if (entries[_profileCursor].FormIndex is { } fi) Form.Cursor = fi;
    }

    private void JumpConfigCursor(int delta)
    {
        var entries = VisibleConfigEntries();
        if (!UsesFilteredConfig)
        {
            Form.Cursor = Math.Clamp(Form.Cursor + delta, 0, entries.Count - 1);
            return;
        }

        _profileCursor = Math.Clamp(_profileCursor + delta, 0, entries.Count - 1);
        if (entries[_profileCursor].FormIndex is { } fi) Form.Cursor = fi;
    }

    // Keep run-only defaults separate from saved fields. Explicit edits win even when set to false.
    private bool ProfileDefault(string id) => !Form.Modified.Contains(id) && _profile switch
    {
        Profile.Production => id is "prod-only" or "exclude-test-projects",
        Profile.Ci => id == "fail-on-unassessed",
        _ => false,
    };

    private bool Checked(string id) => ProfileDefault(id) || Form.Bool(id);

    private ScanOptions ProfileOptions()
    {
        var o = Form.BuildOptions();
        foreach (var field in ConfigForm.Fields.Where(f => ProfileDefault(f.Id)))
        {
            field.Write!(o, true);
            o.ExplicitFlags.Add(field.Flag!);
        }
        o.LicensesOnly = _profile == Profile.Licenses;
        ConfigMerger.ApplyDerivedDefaults(o);
        return o;
    }

    private bool EntryKey(ConsoleKeyInfo k)
    {
        switch (k.Key)
        {
            case ConsoleKey.Tab or ConsoleKey.UpArrow or ConsoleKey.DownArrow:
                var back = k.Key == ConsoleKey.UpArrow || (k.Key == ConsoleKey.Tab && k.Modifiers.HasFlag(ConsoleModifiers.Shift));
                _entryRow = (_entryRow + (back ? 2 : 1)) % 3;
                return true;
            case ConsoleKey.PageDown:
                _advanced = true;
                _profileCursor = 0;
                return true;
            case ConsoleKey.PageUp:
                return true;
            case ConsoleKey.LeftArrow or ConsoleKey.RightArrow or ConsoleKey.Spacebar when _entryRow == 1:
                _profile = (Profile)(((int)_profile + (k.Key == ConsoleKey.LeftArrow ? ProfileNames.Length - 1 : 1)) % ProfileNames.Length);
                _profileCursor = 0;
                return true;
            case ConsoleKey.Enter when _entryRow == 1 && _profile == Profile.Custom:
                _advanced = true;
                _profileCursor = 0;
                return true;
            case ConsoleKey.Enter:
            case ConsoleKey.Spacebar when _entryRow == 2:
                StartScan();
                return true;
            default:
                if (_entryRow != 0 && k.KeyChar is 'm' or 'M' && CanSaveConfig)
                {
                    OptInRequiredTrivy();
                    return true;
                }

                return _entryRow != 0 && k.Key != ConsoleKey.Escape;
        }
    }

    private void OptInRequiredTrivy()
    {
        try
        {
            var o = ProfileOptions();
            var located = RepoConfig.Locate(o.Target, o.ConfigPath, o.ExplicitFlags.Contains("--no-config"));
            if (located.Path is { } path) ConfigMerger.Apply(o, located.Load(), path);
            if (o.RequiredTrivy.Count == 0)
            {
                SetToast("No required Trivy categories configured; press F3 to choose manually.", error: false);
                return;
            }

            var merged = o.Trivy.Concat(o.RequiredTrivy).Distinct(StringComparer.Ordinal).ToList();
            Form["trivy"] = string.Join(",", merged);
            ConfigError = null;
            SetToast($"Enabled Trivy ({Form["trivy"]}) for this run only.", error: false);
        }
        catch (Exception ex) when (ex is UsageException or ConfigException or IOException or UnauthorizedAccessException)
        {
            SetToast(ex.Message, error: true);
        }
    }

    private string ManifestHint()
    {
        var target = Form[ConfigForm.Target].Trim();
        if (_previewTarget == target) return _manifestHint;
        _previewTarget = target;
        try
        {
            var names = Discoverer.Preview(target).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.Ordinal).ToList();
            _manifestHint = names.Count > 0 ? string.Join(", ", names) : "none in quick check";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            _manifestHint = "unavailable";
        }
        return _manifestHint;
    }

    private void RenderEntry(List<string> body, int width)
    {
        string Row(int i, string text) => _entryRow == i ? Selection(text, width) : "  " + text;
        body.Add(Row(0, "Target    " + EditorText(ConfigForm.Target, Form[ConfigForm.Target], _entryRow == 0, width - 15)));
        body.Add(Row(1, $"Profile   ‹ {ProfileNames[(int)_profile]} ›" + (_profile == Profile.Custom ? "   Enter to configure" : "")));
        body.Add(Row(2, RunButtonLabel()));
        body.Add("");
        body.Add(_theme.Accent(_profile switch
        {
            Profile.Licenses => " Effective license audit",
            Profile.Feeds => " Effective private feed check",
            Profile.Audit => " Effective decision audit",
            _ => " Effective scan",
        }));
        if (_editing == ConfigForm.Target && _entryRow == 0 && Form.Modified.Contains(ConfigForm.Target))
        {
            body.Add("   Tab to check this target and see its settings.");
            return;
        }
        body.Add("   Detected   " + S(ManifestHint()));
        try
        {
            var o = ProfileOptions();
            var located = RepoConfig.Locate(o.Target, o.ConfigPath, o.ExplicitFlags.Contains("--no-config"));
            if (located.Path is { } path) ConfigMerger.Apply(o, located.Load(), path);

            if (_profile == Profile.Feeds)
            {
                var nugetFeed = !string.IsNullOrWhiteSpace(_deps.GetEnvironmentVariable("TROMBA_NUGET_FEED"));
                var npmFeed = !string.IsNullOrWhiteSpace(_deps.GetEnvironmentVariable("TROMBA_NPM_FEED"));
                var configured = new List<string>();
                if (nugetFeed) configured.Add("TROMBA_NUGET_FEED");
                if (npmFeed) configured.Add("TROMBA_NPM_FEED");
                body.Add("   Feeds      " + (configured.Count == 0
                    ? _theme.Warn("none set (configure TROMBA_NUGET_FEED / TROMBA_NPM_FEED)")
                    : _theme.Bold(string.Join(", ", configured))));
                body.Add("   Network    " + (configured.Count == 0 ? _theme.Dim("none (env not configured)") : _theme.Bold("private feeds")));
                if (!string.IsNullOrWhiteSpace(o.Baseline)) body.Add("   Baseline   " + S(o.Baseline));
                body.Add("   Config     " + S(located.Path ?? "repository defaults"));
                body.Add("");
                body.Add(_theme.Dim(" Checks project packages against private feeds; press e on results for approval request Markdown."));
                body.Add(_theme.Dim(" F3 shows feed check options (saving to .tromba/config.yaml disabled)."));
                return;
            }

            if (_profile == Profile.Audit)
            {
                body.Add("   Network    " + _theme.Dim("offline"));
                body.Add($"   Scope      {S(AuditScope)} · ecosystem {S(o.Ecosystem)}" + (AuditFailOnExpired ? " · fail on expired" : ""));
                body.Add("   Analysis   license overrides, exceptions, custom tiers and suppressions");
                body.Add("   Config     " + S(located.Path ?? "no .tromba/config.yaml found"));
                body.Add("");
                body.Add(_theme.Dim(" Lists recorded risk decisions with expiry/review/stale flags; press e on results to export."));
                body.Add(_theme.Dim(" F3 shows audit options (saving to .tromba/config.yaml disabled)."));
                return;
            }

            var network = o.Sources.Where(s => !s.StartsWith("local:", StringComparison.OrdinalIgnoreCase)).Concat(o.Enrichments).ToList();
            if (o.Health.Any(HealthKinds.NeedsRegistry)) network.Add("package registries");
            if (o.CheckFeeds) network.Add("private feeds");
            if (o.AllowRestore) network.Add("dotnet restore");
            if (o.Trivy.Count > 0) network.Add(o.Trivy.Contains(ManagedCategories.Containers) ? "trivy DB/registry" : "trivy DB/checks");
            var filters = ReportViews.ScanFilters(o.ToEffectiveOptions()).Predicates();
            body.Add("   Network    " + (network.Count == 0 ? _theme.Dim("offline") : _theme.Bold(S(string.Join(", ", network)))));
            body.Add($"   Restore    {(o.AllowRestore ? "enabled" : "off")}    Cache {(o.CacheEnabled ? "on" : "off")}    Ecosystem {S(o.Ecosystem)}");
            if (o.LicensesOnly)
            {
                body.Add($"   Policy     license tiers {(o.FailOnLicense.Count == 0 ? "none" : S(string.Join(",", o.FailOnLicense)))}" +
                    (o.DenyLicenses.Count > 0 ? $" · deny {S(string.Join(",", o.DenyLicenses))}" : ""));
                body.Add("   Analysis   licenses only · no vulnerability, health or reachability checks");
                body.Add("   Config     " + S(located.Path ?? "repository defaults"));
                body.Add("");
                body.Add(_theme.Dim(" On results: o curates overrides, T manages license tiers, e exports license reports."));
                body.Add(_theme.Dim(" F3 shows license options (saving to .tromba/config.yaml disabled)."));
                return;
            }
            body.Add($"   Policy     {S(o.FailOn)} · {(o.FilterAffectsPolicy ? "scan filters" : "all active")}" +
                (o.FailOnUnassessed ? " · fail if unassessed" : "") + (o.FailOnNewOnly ? " · new only" : ""));
            body.Add($"   Filters    {(filters.Count == 0 ? "none" : S(string.Join(", ", filters)))}");
            body.Add($"   Analysis   licenses {(o.Licenses ? "on" : "off")} · reachability {(o.Reachability ? "on" : "off")} · health {(o.Health.Count == 0 ? "off" : S(string.Join(",", o.Health)))}");
            var missingReq = o.RequiredTrivy.Where(c => !o.Trivy.Contains(c, StringComparer.Ordinal)).ToList();
            if (missingReq.Count > 0)
            {
                body.Add(_theme.Warn($"   Trivy      required: {S(string.Join(",", o.RequiredTrivy))} · press m to opt in for this run"));
            }
            else if (o.Trivy.Count > 0)
            {
                var targets = o.Images.Count + o.ImageArchives.Count;
                body.Add($"   Trivy      {S(string.Join(",", o.Trivy))}{(targets > 0 ? $" · {targets} image target(s)" : "")}");
            }
            body.Add($"   Sources    {S(string.Join(", ", o.Sources))}");
            body.Add("   Config     " + S(located.Path ?? "repository defaults"));
            body.Add("");
            body.Add(_theme.Dim(" F3 opens all options. Profile overrides apply to this run only."));
        }
        catch (Exception ex) when (ex is UsageException or ConfigException or IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            body.Add(_theme.Error("   Check options · " + S(ex.Message)));
        }
    }
}
