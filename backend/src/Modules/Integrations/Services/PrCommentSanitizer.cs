using System.Text;
using System.Text.RegularExpressions;

namespace TrombaPortal.Modules.Integrations.Services;

/// <summary>
/// Renders untrusted model text, file paths, and package names as inert Markdown text before posting to a PR:
/// scrubs secrets, strips forged Tromba HTML markers, neutralizes URL schemes, HTML-encodes tags,
/// breaks @ / # / ! mentions, and escapes Markdown links, images, and table separators.
/// </summary>
public static partial class PrCommentSanitizer
{
    private const char ZeroWidthSpace = '\u200B';

    private static readonly Regex Secrets = new(
        @"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)" +
        @"|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|gh[pousr]_[a-z0-9_.\-]{20,}|github_pat_[a-z0-9_]{20,}" +
        @"|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+" +
        @"|\bBearer\s+[A-Za-z0-9._~+/\-=]+|[A-Za-z0-9]{75}AZDO[A-Za-z0-9]{5}" +
        @"|(?:accountkey|sharedaccesskey|password|pwd|client[_-]?secret|aws_secret_access_key|api[_-]?key|access[_-]?token|sig)[""']?\s*[:=]\s*[""']?[^;""'\s&,]+" +
        @"|://[^/\s:]+:[^/\s@]+@",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private static readonly Regex ForgedMarkerComment = new(
        @"<!--[\s\S]*?tromba[\s\S]*?-->",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private static readonly Regex ForgedMarkerToken = new(
        @"tromba(?:-ai-(?:review|finding)|:pr-comment)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private static readonly Regex SchemeSeparator = new(
        @"://",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private static readonly Regex DangerousScheme = new(
        @"\b(javascript|vbscript|data|mailto):",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private static readonly Regex WhitespaceRun = new(
        @"\s+",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    public static string RedactSecrets(string value) => Secrets.Replace(value, "[REDACTED_SECRET]");

    public static string SanitizeInline(string? value, int maxChars = 400)
    {
        if (string.IsNullOrWhiteSpace(value)) return string.Empty;
        var sb = new StringBuilder(value.Length);
        foreach (var ch in value)
        {
            if (ch == '\0') continue;
            sb.Append(char.IsControl(ch) ? ' ' : ch);
        }
        var collapsed = WhitespaceRun.Replace(sb.ToString(), " ").Trim();
        return SanitizeCore(collapsed, maxChars);
    }

    public static string SanitizeBlock(string? value, int maxChars = 2000)
    {
        if (string.IsNullOrWhiteSpace(value)) return string.Empty;
        var normalized = value.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');
        var sb = new StringBuilder(normalized.Length);
        foreach (var ch in normalized)
        {
            if (ch == '\0') continue;
            if (ch == '\n' || !char.IsControl(ch)) sb.Append(ch);
        }
        return SanitizeCore(sb.ToString().Trim(), maxChars);
    }

    private static string SanitizeCore(string input, int maxChars)
    {
        if (input.Length == 0 || maxChars <= 0) return string.Empty;

        var text = Secrets.Replace(input, "[REDACTED_SECRET]");
        text = ForgedMarkerComment.Replace(text, string.Empty);
        text = ForgedMarkerToken.Replace(text, string.Empty);
        text = SchemeSeparator.Replace(text, $":{ZeroWidthSpace}//");
        text = DangerousScheme.Replace(text, $"$1:{ZeroWidthSpace}");

        var sb = new StringBuilder(Math.Min(text.Length * 2, maxChars + 16));
        foreach (var ch in text)
        {
            string piece = ch switch
            {
                '&' => "&amp;",
                '<' => "&lt;",
                '>' => "&gt;",
                '"' => "&quot;",
                '@' => $"@{ZeroWidthSpace}",
                '#' => $"#{ZeroWidthSpace}",
                '!' => $"!{ZeroWidthSpace}",
                '\\' => @"\\",
                '[' => @"\[",
                ']' => @"\]",
                '(' => @"\(",
                ')' => @"\)",
                '|' => @"\|",
                '`' => @"\`",
                '*' => @"\*",
                '_' => @"\_",
                '~' => @"\~",
                _ => string.Empty
            };

            var needed = piece.Length > 0 ? piece.Length : 1;
            if (sb.Length + needed > maxChars) break;
            if (piece.Length > 0) sb.Append(piece);
            else sb.Append(ch);
        }

        return sb.ToString().Trim();
    }
}
