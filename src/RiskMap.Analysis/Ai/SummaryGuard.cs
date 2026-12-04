using System.Text.RegularExpressions;

namespace RiskMap.Analysis.Ai;

/// <summary>
/// Vérifie et nettoie le texte rédigé par l'IA avant de l'afficher :
///   - retire toute CVE qui ne figurait pas dans les données transmises (l'IA n'a pas le droit d'en inventer) ;
///   - retire la mise en forme Markdown et le « raisonnement » de certains modèles (&lt;think&gt;...&lt;/think&gt;).
/// </summary>
public static class SummaryGuard
{
    public const string RemovedCveMarker = "[CVE non vérifiée retirée]";

    private static readonly Regex CveId = new(@"\bCVE-\d{4}-\d{4,}\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly Regex Think = new(@"<think>.*?(</think>|$)", RegexOptions.Singleline | RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex Heading = new(@"^\s{0,3}#{1,6}\s*", RegexOptions.Multiline | RegexOptions.Compiled);
    private static readonly Regex Emphasis = new(@"(\*\*|__|\*|`)", RegexOptions.Compiled);
    private static readonly Regex Bullet = new(@"^[ \t]*[-•*][ \t]+", RegexOptions.Multiline | RegexOptions.Compiled);
    private static readonly Regex BlankLines = new(@"\n{3,}", RegexOptions.Compiled);

    /// <summary>Nettoie le texte et retire les CVE non autorisées. Renvoie aussi le nombre de CVE retirées.</summary>
    public static (string Text, int RemovedCves) Clean(string text, IReadOnlySet<string> allowedCves)
    {
        var removed = 0;
        var result = Think.Replace(text, "");
        result = CveId.Replace(result, m =>
        {
            if (allowedCves.Contains(m.Value)) return m.Value.ToUpperInvariant();
            removed++;
            return RemovedCveMarker;
        });

        result = Heading.Replace(result, "");
        result = Bullet.Replace(result, "• ");
        result = Emphasis.Replace(result, "");
        result = BlankLines.Replace(result.Replace("\r\n", "\n"), "\n\n").Trim();

        if (removed > 0)
            result += $"\n\n(Note : {removed} référence(s) CVE absente(s) des résultats de la NVD ont été retirée(s) de ce texte.)";
        return (result, removed);
    }
}
