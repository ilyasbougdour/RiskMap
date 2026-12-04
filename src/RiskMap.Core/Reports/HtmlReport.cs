using System.Globalization;
using System.Net;
using System.Text;
using RiskMap.Core.Models;

namespace RiskMap.Core.Reports;

/// <summary>
/// Rapport de scan en HTML : un seul fichier, lisible dans n'importe quel navigateur et imprimable en PDF.
/// Contenu : synthèse du réseau, carte, tableau des machines, détail de chaque machine (services, CVE, calcul du score,
/// synthèse IA), méthode et limites.
/// </summary>
public static class HtmlReport
{
    /// <summary>CVE affichées directement par service ; les autres sont repliées (« voir les N autres »).</summary>
    private const int VisibleCvesPerService = 8;

    private static readonly CultureInfo Fr = CultureInfo.GetCultureInfo("fr-FR");

    /// <param name="methodology">Lignes décrivant la méthode de calcul (règles en vigueur), affichées en fin de rapport.</param>
    public static string Generate(ScanResult result, IEnumerable<string>? methodology = null)
    {
        var hosts = result.Hosts
            .OrderByDescending(h => h.Risk?.Score ?? -1)
            .ThenBy(h => h.IpAddress, IpOrder.Instance)
            .ToList();
        var services = hosts.SelectMany(h => h.Services).ToList();
        var cves = services.SelectMany(s => s.Vulnerabilities).ToList();

        var sb = new StringBuilder();
        sb.Append($$"""
            <!DOCTYPE html>
            <html lang="fr">
            <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>RiskMap — rapport {{E(result.Target)}}</title>
            <style>{{Css}}</style>
            </head>
            <body>
            <header>
              <div class="brand">RiskMap</div>
              <h1>Rapport de scan — {{E(result.Target)}}</h1>
              <p class="muted">{{E(Period(result))}} · généré le {{DateTime.Now.ToString("dd/MM/yyyy à HH:mm", Fr)}}</p>
            </header>
            """);

        if (result.AiDataSentOutside)
        {
            sb.Append("""
                <div class="alert">Les synthèses de ce rapport ont été rédigées par un service d'IA en ligne :
                l'inventaire du réseau (adresses, services, versions, CVE) a été envoyé à ce service.</div>
                """);
        }

        // --- Chiffres clés ---
        var critical = cves.Where(v => v.Severity == "CRITICAL").Select(v => v.CveId).Distinct().Count();
        var exploited = cves.Where(v => v.KnownExploited).Select(v => v.CveId).Distinct().Count();
        sb.Append("<section class=\"tiles\">");
        Tile(sb, hosts.Count.ToString(), "machines actives");
        Tile(sb, services.Count.ToString(), "ports ouverts");
        Tile(sb, cves.Select(v => v.CveId).Distinct().Count().ToString(), $"CVE potentielles, dont {critical} critique(s)");
        Tile(sb, exploited.ToString(), "CVE activement exploitées (CISA)");
        sb.Append("</section><section class=\"levels\">");
        foreach (var level in new RiskLevel?[] { RiskLevel.Critical, RiskLevel.High, RiskLevel.Medium, RiskLevel.Low, null })
        {
            var count = hosts.Count(h => h.Risk?.Level == level);
            if (level == null && count == 0) continue;
            sb.Append($"<div class=\"level\" style=\"background:{Color(level)}\"><b>{count}</b>{E(LevelText(level))}</div>");
        }
        sb.Append("</section>");

        // --- Synthèse du réseau ---
        if (!string.IsNullOrWhiteSpace(result.AiSummary))
        {
            sb.Append("<h2>Synthèse du réseau</h2><div class=\"summary\">");
            sb.Append(Paragraphs(result.AiSummary));
            sb.Append($"<p class=\"source\">Rédigée par : {E(result.AiSummarySource ?? "non précisé")}</p></div>");
        }

        // --- Carte ---
        if (hosts.Count > 0)
        {
            sb.Append("<h2>Carte du réseau</h2><div class=\"map\">");
            sb.Append(MapSvg(result.Target, hosts));
            sb.Append("</div>");
        }

        // --- Tableau des machines ---
        sb.Append("<h2>Machines</h2><table><thead><tr><th>Adresse</th><th>Nom</th><th>Système (estimation)</th><th>Ports</th><th>CVE</th><th>Score</th><th>Niveau</th></tr></thead><tbody>");
        foreach (var h in hosts)
        {
            var hostCves = h.Services.SelectMany(s => s.Vulnerabilities).Select(v => v.CveId).Distinct().Count();
            sb.Append($"<tr><td><a href=\"#h-{Id(h)}\">{E(h.IpAddress)}</a></td><td>{E(h.Hostname ?? h.Vendor ?? "")}</td>" +
                      $"<td>{E(OsText(h))}</td><td>{h.Services.Count}</td><td>{hostCves}</td>" +
                      $"<td class=\"num\">{h.Risk?.Score.ToString() ?? "—"}</td><td>{Badge(h.Risk?.Level)}</td></tr>");
        }
        sb.Append("</tbody></table>");

        // --- Détail par machine ---
        foreach (var h in hosts) HostSection(sb, h);

        // --- Méthode et limites ---
        sb.Append("<h2>Méthode et limites</h2><div class=\"method\"><ul>");
        foreach (var line in methodology ?? Array.Empty<string>()) sb.Append($"<li>{E(line)}</li>");
        sb.Append("""
            <li>État d'une version : <b>identifiée</b> (logiciel et version lus dans la bannière) ; <b>masquée</b> (le service cache
            sa version : bonne pratique, mais le risque reste inconnu, pas faible) ; <b>non déterminée</b> (l'outil n'a pas pu la lire :
            cela ne dit rien sur la machine).</li>
            <li>Les CVE viennent uniquement de la base publique NVD, d'après le logiciel et la version annoncés. Une machine est dite
            <b>potentiellement vulnérable</b> : un système peut corriger une faille sans changer de numéro de version
            (paquets Debian ou Ubuntu par exemple). À vérifier sur la machine.</li>
            <li>Sans version, aucune recherche de CVE n'est possible pour un service.</li>
            <li>Le système d'exploitation est une estimation, avec un niveau de confiance, construite à partir d'indices
            (TTL, bannières, ports, fabricant de la carte réseau).</li>
            <li>La synthèse est rédigée par une IA à partir des seuls résultats du scan ; elle ne peut citer que les CVE trouvées
            dans la NVD. Les synthèses « automatiques » sont produites par des règles, sans IA.</li>
            <li>Cadre légal : ce scan ne doit être fait que sur un réseau qui vous appartient ou pour lequel vous avez une autorisation écrite.</li>
            </ul></div>
            """);

        sb.Append($"<footer>RiskMap · {E(result.Target)} · {E(Period(result))}</footer></body></html>");
        return sb.ToString();
    }

    private static void HostSection(StringBuilder sb, Host h)
    {
        sb.Append($"<section class=\"host\" id=\"h-{Id(h)}\"><div class=\"host-head\"><h3>{E(h.IpAddress)}");
        if (!string.IsNullOrEmpty(h.Hostname)) sb.Append($" <span class=\"muted\">{E(h.Hostname)}</span>");
        sb.Append($"</h3>{Badge(h.Risk?.Level, h.Risk?.Score)}</div>");

        sb.Append($"<p><b>Système :</b> {E(OsText(h))}");
        if (h.Os.Clues.Count > 0) sb.Append($" <span class=\"muted\">— indices : {E(string.Join(", ", h.Os.Clues))}</span>");
        sb.Append("</p><p class=\"muted\">");
        sb.Append($"MAC : {E(h.MacAddress ?? "inconnue")} · Fabricant : {E(h.Vendor ?? "inconnu")} · TTL : {E(h.Ttl?.ToString() ?? "pas de réponse au ping")}");
        sb.Append("</p>");

        // Services
        if (h.Services.Count == 0)
        {
            sb.Append("<p>Aucun port ouvert parmi ceux testés.</p>");
        }
        else
        {
            sb.Append("<table><thead><tr><th>Port</th><th>Service</th><th>Bannière</th><th>Logiciel</th><th>Version</th><th>État</th><th>CVE</th></tr></thead><tbody>");
            foreach (var s in h.Services.OrderBy(s => s.Port))
            {
                sb.Append($"<tr><td class=\"num\">{s.Port}</td><td>{E(s.Name ?? "")}</td><td class=\"banner\">{E(s.RawBanner ?? "—")}</td>" +
                          $"<td>{E(s.Product ?? "")}</td><td>{E(s.Version ?? "")}</td><td>{StateBadge(s.VersionState)}</td><td>{E(CveLookupText(s))}</td></tr>");
            }
            sb.Append("</tbody></table>");
        }

        // CVE
        var withCves = h.Services.Where(s => s.Vulnerabilities.Count > 0).OrderBy(s => s.Port).ToList();
        if (withCves.Count > 0)
        {
            sb.Append("<h4>Vulnérabilités potentielles (CVE)</h4>");
            foreach (var s in withCves)
            {
                var sorted = s.Vulnerabilities
                    .OrderByDescending(v => v.KnownExploited)
                    .ThenByDescending(v => v.CvssScore ?? 0)
                    .ToList();
                sb.Append($"<p class=\"cve-title\">{E($"{s.Product} {s.Version}")} — port {s.Port} — {sorted.Count} CVE</p>");
                CveTable(sb, sorted.Take(VisibleCvesPerService));
                if (sorted.Count > VisibleCvesPerService)
                {
                    sb.Append($"<details><summary>Voir les {sorted.Count - VisibleCvesPerService} autres CVE</summary>");
                    CveTable(sb, sorted.Skip(VisibleCvesPerService));
                    sb.Append("</details>");
                }
            }
        }

        // Calcul du score
        if (h.Risk != null)
        {
            sb.Append("<h4>Calcul du score</h4><table class=\"factors\"><tbody>");
            foreach (var f in h.Risk.Factors)
                sb.Append($"<tr><td class=\"num\">+{f.Points}</td><td>{E(f.Reason)}</td></tr>");
            sb.Append($"<tr class=\"total\"><td class=\"num\">{h.Risk.Score}</td><td>Total : risque {E(LevelText(h.Risk.Level).ToLowerInvariant())}</td></tr></tbody></table>");
        }

        // Synthèse
        if (!string.IsNullOrWhiteSpace(h.AiSummary))
        {
            sb.Append("<h4>Synthèse</h4><div class=\"summary\">");
            sb.Append(Paragraphs(h.AiSummary));
            sb.Append($"<p class=\"source\">Rédigée par : {E(h.AiSummarySource ?? "non précisé")}</p></div>");
        }
        sb.Append("</section>");
    }

    private static void CveTable(StringBuilder sb, IEnumerable<Vulnerability> list)
    {
        sb.Append("<table class=\"cves\"><thead><tr><th>CVE</th><th>CVSS</th><th>Gravité</th><th>Description (NVD)</th></tr></thead><tbody>");
        foreach (var v in list)
        {
            var kev = v.KnownExploited ? " <span class=\"kev\" title=\"Catalogue CISA des vulnérabilités activement exploitées\">exploitée</span>" : "";
            sb.Append($"<tr><td class=\"cve-id\"><a href=\"{E(v.Url)}\">{E(v.CveId)}</a>{kev}</td>" +
                      $"<td class=\"num\">{(v.CvssScore is double c ? c.ToString("0.0", Fr) : "—")}</td>" +
                      $"<td>{SeverityBadge(v.Severity)}</td><td class=\"desc\">{E(v.Description ?? "")}</td></tr>");
        }
        sb.Append("</tbody></table>");
    }

    // --- Carte SVG (même principe que la carte de l'application) ----------------------------------

    private static string MapSvg(string target, List<Host> hosts)
    {
        const double width = 900, height = 540, node = 44;
        var center = (X: width / 2, Y: height / 2);
        var ordered = hosts.OrderBy(h => h.IpAddress, IpOrder.Instance).ToList();
        var rings = ordered.Count <= 14 ? 1 : 2;
        var sb = new StringBuilder($"<svg viewBox=\"0 0 {width} {height}\" xmlns=\"http://www.w3.org/2000/svg\" role=\"img\" aria-label=\"Carte du réseau\">");

        var positions = new List<(double X, double Y)>();
        for (var i = 0; i < ordered.Count; i++)
        {
            var ring = rings == 1 ? 0 : i % 2;
            var radius = (rings == 1 ? 190 : 140 + ring * 90);
            var angle = 2 * Math.PI * i / ordered.Count - Math.PI / 2;
            positions.Add((center.X + radius * 1.6 * Math.Cos(angle), center.Y + radius * Math.Sin(angle)));
        }

        foreach (var p in positions)
            sb.Append(Invariant($"<line x1=\"{center.X:0}\" y1=\"{center.Y:0}\" x2=\"{p.X:0}\" y2=\"{p.Y:0}\" stroke=\"#cfd8dc\" stroke-width=\"2\"/>"));
        sb.Append(Invariant($"<circle cx=\"{center.X:0}\" cy=\"{center.Y:0}\" r=\"58\" fill=\"#37474f\"/>"));
        sb.Append(Invariant($"<text x=\"{center.X:0}\" y=\"{center.Y + 5:0}\" text-anchor=\"middle\" fill=\"#fff\" font-size=\"15\" font-weight=\"600\">{E(target)}</text>"));

        for (var i = 0; i < ordered.Count; i++)
        {
            var h = ordered[i];
            var (x, y) = positions[i];
            sb.Append($"<a href=\"#h-{Id(h)}\">");
            sb.Append(Invariant($"<circle cx=\"{x:0}\" cy=\"{y:0}\" r=\"{node / 2}\" fill=\"{Color(h.Risk?.Level)}\" stroke=\"#fff\" stroke-width=\"2\"><title>{E(h.IpAddress)} — {E(LevelText(h.Risk?.Level))}</title></circle>"));
            sb.Append(Invariant($"<text x=\"{x:0}\" y=\"{y + 5:0}\" text-anchor=\"middle\" fill=\"#fff\" font-size=\"15\" font-weight=\"700\">{E(h.Risk?.Score.ToString() ?? "?")}</text>"));
            sb.Append(Invariant($"<text x=\"{x:0}\" y=\"{y + node / 2 + 17:0}\" text-anchor=\"middle\" font-size=\"14\" font-weight=\"600\" fill=\"#263238\">{E(h.IpAddress)}</text>"));
            var label = h.Hostname ?? h.Os.Name;
            if (!string.IsNullOrEmpty(label))
                sb.Append(Invariant($"<text x=\"{x:0}\" y=\"{y + node / 2 + 33:0}\" text-anchor=\"middle\" font-size=\"13\" fill=\"#607d8b\">{E(Shorten(label, 28))}</text>"));
            sb.Append("</a>");
        }
        sb.Append("</svg>");
        return sb.ToString();
    }

    // --- Outils -----------------------------------------------------------------------------------

    private static void Tile(StringBuilder sb, string number, string label) =>
        sb.Append($"<div class=\"tile\"><b>{E(number)}</b><span>{E(label)}</span></div>");

    private static string Badge(RiskLevel? level, int? score = null) =>
        $"<span class=\"badge\" style=\"background:{Color(level)}\">{E(LevelText(level))}{(score is int s ? $" · {s}" : "")}</span>";

    private static string StateBadge(InfoState state) => state switch
    {
        InfoState.Identified => "<span class=\"state ok\">identifiée</span>",
        InfoState.Hidden => "<span class=\"state hidden\">masquée</span>",
        _ => "<span class=\"state unknown\">non déterminée</span>",
    };

    private static string SeverityBadge(string? severity) => severity switch
    {
        "CRITICAL" => "<span class=\"sev\" style=\"background:#c62828\">critique</span>",
        "HIGH" => "<span class=\"sev\" style=\"background:#e65c00\">élevée</span>",
        "MEDIUM" => "<span class=\"sev\" style=\"background:#c78a00\">moyenne</span>",
        "LOW" => "<span class=\"sev\" style=\"background:#2e7d32\">faible</span>",
        _ => "<span class=\"sev\" style=\"background:#757575\">non notée</span>",
    };

    public static string CveLookupText(Service s) => s.CveLookup switch
    {
        CveLookupState.Done => s.Vulnerabilities.Count == 0 ? "aucune connue" : $"{s.Vulnerabilities.Count}",
        CveLookupState.Failed => "recherche impossible (NVD injoignable)",
        CveLookupState.NotListed => "non recherchées (logiciel non répertorié)",
        _ => s.VersionState == InfoState.Identified ? "non recherchées" : "non recherchées (sans version)",
    };

    private static string OsText(Host h) =>
        h.Os.Name == null ? "non déterminé" : $"{h.Os.Name} (confiance {h.Os.Confidence} %)";

    public static string LevelText(RiskLevel? level) => level switch
    {
        RiskLevel.Low => "Faible",
        RiskLevel.Medium => "Moyen",
        RiskLevel.High => "Élevé",
        RiskLevel.Critical => "Critique",
        _ => "Non analysé",
    };

    private static string Color(RiskLevel? level) => level switch
    {
        RiskLevel.Low => "#2e7d32",
        RiskLevel.Medium => "#c78a00",
        RiskLevel.High => "#e65c00",
        RiskLevel.Critical => "#c62828",
        _ => "#757575",
    };

    private static string Period(ScanResult r) => r.FinishedAt is DateTime end
        ? $"scan du {r.StartedAt.ToString("dd/MM/yyyy à HH:mm", Fr)}, durée {(end - r.StartedAt).TotalSeconds:0} s"
        : $"scan du {r.StartedAt.ToString("dd/MM/yyyy à HH:mm", Fr)}";

    /// <summary>Texte brut → paragraphes HTML (les listes numérotées restent sur des lignes séparées).</summary>
    private static string Paragraphs(string text) => string.Concat(
        text.Replace("\r\n", "\n").Split("\n\n", StringSplitOptions.RemoveEmptyEntries)
            .Select(p => $"<p>{E(p.Trim()).Replace("\n", "<br>")}</p>"));

    private static string Id(Host h) => h.IpAddress.Replace('.', '-');

    private static string Shorten(string text, int max) => text.Length <= max ? text : text[..(max - 1)] + "…";

    private static string E(string? text) => WebUtility.HtmlEncode(text ?? "");

    private static string Invariant(FormattableString s) => s.ToString(CultureInfo.InvariantCulture);

    /// <summary>Trie les adresses IP dans l'ordre numérique (192.168.56.2 avant 192.168.56.10).</summary>
    private sealed class IpOrder : IComparer<string>
    {
        public static readonly IpOrder Instance = new();

        public int Compare(string? x, string? y) =>
            IPAddress.TryParse(x, out var a) && IPAddress.TryParse(y, out var b)
                ? ((ReadOnlySpan<byte>)a.GetAddressBytes()).SequenceCompareTo(b.GetAddressBytes())
                : string.Compare(x, y, StringComparison.Ordinal);
    }

    private const string Css = """
        :root { --ink:#263238; --muted:#607d8b; --line:#e0e6ea; --bg:#f5f7f8; }
        * { box-sizing: border-box; }
        body { font-family: "Segoe UI", system-ui, -apple-system, sans-serif; color: var(--ink); margin: 0 auto; max-width: 1100px; padding: 28px 32px 60px; line-height: 1.45; }
        header { border-bottom: 3px solid #37474f; margin-bottom: 18px; padding-bottom: 10px; }
        .brand { font-weight: 700; letter-spacing: .08em; color: var(--muted); text-transform: uppercase; font-size: 13px; }
        h1 { margin: 4px 0; font-size: 26px; }
        h2 { margin: 34px 0 10px; font-size: 20px; border-bottom: 1px solid var(--line); padding-bottom: 4px; }
        h3 { margin: 0; font-size: 18px; }
        h4 { margin: 18px 0 6px; font-size: 15px; }
        .muted { color: var(--muted); font-weight: normal; }
        .alert { background: #fff3e0; border: 1px solid #ffb74d; border-radius: 6px; padding: 10px 14px; margin: 12px 0; }
        .tiles, .levels { display: flex; gap: 10px; flex-wrap: wrap; margin: 12px 0; }
        .tile { flex: 1; min-width: 160px; background: var(--bg); border: 1px solid var(--line); border-radius: 6px; padding: 10px 14px; }
        .tile b { display: block; font-size: 28px; }
        .tile span { color: var(--muted); }
        .level { flex: 1; min-width: 110px; color: #fff; border-radius: 6px; padding: 8px 12px; }
        .level b { display: block; font-size: 22px; }
        .summary { background: #f3f6fb; border: 1px solid #d6deeb; border-radius: 6px; padding: 4px 16px; }
        .source { color: var(--muted); font-size: 12px; }
        .map { border: 1px solid var(--line); border-radius: 6px; background: #fafafa; }
        .map svg { width: 100%; height: auto; display: block; }
        table { border-collapse: collapse; width: 100%; margin: 8px 0; font-size: 13px; }
        th, td { text-align: left; padding: 5px 8px; border-bottom: 1px solid var(--line); vertical-align: top; }
        th { background: var(--bg); font-weight: 600; }
        td.num { text-align: right; white-space: nowrap; font-variant-numeric: tabular-nums; }
        td.banner { font-family: Consolas, monospace; font-size: 12px; word-break: break-all; }
        td.desc { font-size: 12px; }
        td.cve-id { white-space: nowrap; }
        .badge, .sev, .state, .kev { display: inline-block; border-radius: 4px; padding: 1px 8px; font-size: 12px; font-weight: 600; white-space: nowrap; }
        .badge, .sev { color: #fff; }
        .state.ok { background: #e8f5e9; color: #1b5e20; }
        .state.hidden { background: #fff8e1; color: #8d6e00; }
        .state.unknown { background: #eceff1; color: #455a64; }
        .kev { background: #4a148c; color: #fff; margin-left: 4px; }
        .host { border: 1px solid var(--line); border-radius: 8px; padding: 14px 18px; margin: 18px 0; page-break-inside: avoid; }
        .host-head { display: flex; justify-content: space-between; align-items: center; }
        .cve-title { font-weight: 600; margin: 12px 0 2px; }
        .factors td.num { width: 50px; font-weight: 600; }
        .factors tr.total td { border-top: 2px solid #90a4ae; font-weight: 700; }
        details summary { cursor: pointer; color: #1565c0; margin: 4px 0; }
        .method li { margin: 4px 0; }
        a { color: #1565c0; text-decoration: none; }
        footer { margin-top: 40px; color: var(--muted); font-size: 12px; border-top: 1px solid var(--line); padding-top: 8px; }
        @media print { body { padding: 0; max-width: none; } details { display: none; } .host { break-inside: avoid; } a { color: inherit; } }
        """;
}
