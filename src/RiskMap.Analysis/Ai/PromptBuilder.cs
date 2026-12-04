using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using RiskMap.Analysis.Scoring;
using RiskMap.Core.Models;

namespace RiskMap.Analysis.Ai;

/// <summary>Ce qu'on envoie à l'IA : les consignes, les données, et la liste des CVE qu'elle a le droit de citer.</summary>
public sealed record Prompt(string System, string User, IReadOnlySet<string> AllowedCves);

/// <summary>
/// Construit le texte envoyé à l'IA. Les résultats sont transmis en JSON (données structurées),
/// avec des consignes qui reprennent les règles du projet :
///   - aucune CVE inventée ; « masqué » n'est pas « sûr » ; « non déterminé » ne dit rien ;
///   - « potentiellement vulnérable », jamais « vulnérable ».
/// </summary>
public static class PromptBuilder
{
    /// <summary>CVE transmises par service : les plus graves (et les exploitées) d'abord. Le reste est résumé par des compteurs.</summary>
    public const int MaxCvesPerService = 5;

    /// <summary>Machines transmises pour la synthèse globale (les plus à risque d'abord).</summary>
    public const int MaxHostsInNetworkPrompt = 40;

    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    private const string CommonRules = """
        Règles strictes :
        1. Réponds en français, en texte simple : pas de Markdown, pas de titres, pas de gras, pas de tableau.
        2. Ne cite QUE les CVE présentes dans les données. N'invente jamais d'identifiant CVE, de logiciel, de version ou de port.
        3. Une version « masquée » (versionState = Hidden) est une bonne pratique à signaler, mais elle ne prouve pas que le service est à jour : le risque reste inconnu, pas faible.
        4. Une version « non déterminée » (versionState = Undetermined) est une limite de l'outil : n'en tire aucune conclusion sur la machine.
        5. Écris « potentiellement vulnérable », jamais « vulnérable » : un système peut corriger une faille sans changer de numéro de version (paquets Debian ou Ubuntu par exemple).
        6. Le système d'exploitation est une estimation : précise-le si la confiance est faible (moins de 60 %).
        7. Les CVE avec knownExploited = true sont activement exploitées par des attaquants (catalogue CISA KEV) : elles passent en premier.
        8. Ne recalcule pas le score : reprends le niveau de risque fourni.
        9. Reste concret et bref : le lecteur n'est pas un expert en sécurité.
        10. Commence directement par le constat : pas de salutation, pas de titre, pas de phrase d'introduction sur toi-même.
        """;

    // --- Une machine ----------------------------------------------------------------------------

    public static Prompt ForHost(Host host, RiskRules? rules = null)
    {
        var allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var data = new
        {
            ip = host.IpAddress,
            hostname = host.Hostname,
            macVendor = host.Vendor,
            os = new { name = host.Os.Name ?? "non déterminé", confidence = host.Os.Confidence, clues = host.Os.Clues },
            risk = host.Risk == null ? null : new
            {
                score = host.Risk.Score,
                level = LevelText(host.Risk.Level),
                factors = host.Risk.Factors.Select(f => $"+{f.Points} : {f.Reason}").ToList(),
            },
            services = host.Services.OrderBy(s => s.Port).Select(s => ServiceData(s, rules, allowed)).ToList(),
        };

        var system = $"""
            Tu es un expert en cybersécurité qui explique les résultats d'un scan réseau à une personne qui n'est pas experte.
            On te donne, en JSON, l'analyse d'UNE machine : système d'exploitation estimé, services ouverts, logiciels et versions,
            CVE trouvées dans la base NVD, et le score de risque calculé par l'outil RiskMap.

            {CommonRules}

            Forme attendue (120 à 220 mots) :
            - un paragraphe : ce qui a été trouvé sur cette machine et pourquoi c'est risqué ;
            - puis la ligne « Correctifs prioritaires : » suivie de 2 à 5 actions numérotées (1., 2., ...),
              de la plus urgente à la moins urgente, chacune concrète (mettre à jour tel logiciel, fermer tel port...).
            """;

        var user = "Analyse de la machine (JSON) :\n" + JsonSerializer.Serialize(data, Json);
        return new Prompt(system, user, allowed);
    }

    private static object ServiceData(Service s, RiskRules? rules, HashSet<string> allowed)
    {
        var rule = rules?.RuleFor(s.Port);
        var top = s.Vulnerabilities
            .OrderByDescending(v => v.KnownExploited)
            .ThenByDescending(v => v.CvssScore ?? 0)
            .Take(MaxCvesPerService)
            .ToList();
        foreach (var v in top) allowed.Add(v.CveId);

        return new
        {
            port = s.Port,
            service = s.Name,
            banner = Truncate(s.RawBanner, 120),
            product = s.Product,
            version = s.Version,
            versionState = s.VersionState.ToString(),
            cveLookup = s.CveLookup.ToString(),
            cveCount = s.Vulnerabilities.Count,
            cveBySeverity = s.Vulnerabilities.Count == 0 ? null : s.Vulnerabilities
                .GroupBy(v => v.Severity ?? "UNKNOWN")
                .ToDictionary(g => g.Key, g => g.Count()),
            cves = top.Count == 0 ? null : top.Select(v => new
            {
                id = v.CveId,
                cvss = v.CvssScore,
                severity = v.Severity,
                knownExploited = v.KnownExploited ? true : (bool?)null,
                description = Truncate(v.Description, 220),
            }).ToList(),
            portRisk = rule is { Points: > 0 } ? rule.Reason : null,
            advice = rule is { Points: > 0 } ? rule.Advice : null,
        };
    }

    // --- Tout le réseau -------------------------------------------------------------------------

    public static Prompt ForNetwork(ScanResult result, RiskScorer scorer)
    {
        var allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var hosts = result.Hosts
            .OrderByDescending(h => h.Risk?.Score ?? -1)
            .Take(MaxHostsInNetworkPrompt)
            .Select(h => new
            {
                ip = h.IpAddress,
                name = h.Hostname,
                os = h.Os.Name,
                level = h.Risk == null ? "non analysé" : LevelText(h.Risk.Level),
                score = h.Risk?.Score,
                openPorts = h.Services.Select(s => s.Port).OrderBy(p => p).ToList(),
                issues = TopIssues(h, scorer, allowed),
                unverifiableServices = h.Services.Count(s => s.VersionState != InfoState.Identified),
            })
            .ToList();

        var services = result.Hosts.SelectMany(h => h.Services).ToList();
        var cves = services.SelectMany(s => s.Vulnerabilities).ToList();
        var data = new
        {
            target = result.Target,
            hostCount = result.Hosts.Count,
            hostsByLevel = result.Hosts
                .GroupBy(h => h.Risk == null ? "non analysé" : LevelText(h.Risk.Level))
                .ToDictionary(g => g.Key, g => g.Count()),
            openPortCount = services.Count,
            distinctCveCount = cves.Select(v => v.CveId).Distinct().Count(),
            criticalCveCount = cves.Where(v => v.Severity == "CRITICAL").Select(v => v.CveId).Distinct().Count(),
            knownExploitedCveCount = cves.Where(v => v.KnownExploited).Select(v => v.CveId).Distinct().Count(),
            hosts,
            hostsNotShown = Math.Max(0, result.Hosts.Count - MaxHostsInNetworkPrompt),
        };

        var system = $"""
            Tu es un expert en cybersécurité qui rédige la synthèse globale d'un scan réseau pour une personne qui n'est pas experte
            (par exemple le responsable d'une petite structure). On te donne, en JSON, le résumé de toutes les machines analysées.

            {CommonRules}

            Forme attendue (150 à 260 mots) :
            - un paragraphe : l'état général du réseau (nombre de machines, niveaux de risque, problèmes les plus graves) ;
            - puis la ligne « Priorités pour le réseau : » suivie de 3 à 6 actions numérotées (1., 2., ...),
              de la plus urgente à la moins urgente, en citant l'adresse IP de la machine concernée.
            """;

        var user = "Résumé du scan (JSON) :\n" + JsonSerializer.Serialize(data, Json);
        return new Prompt(system, user, allowed);
    }

    /// <summary>Les problèmes principaux d'une machine, en phrases courtes (pour la synthèse globale).</summary>
    private static List<string> TopIssues(Host host, RiskScorer scorer, HashSet<string> allowed)
    {
        var issues = new List<(int Weight, string Text)>();
        foreach (var s in host.Services)
        {
            var worst = scorer.WorstOf(s.Vulnerabilities);
            if (worst != null)
            {
                allowed.Add(worst.CveId);
                issues.Add((scorer.PointsFor(worst) + (worst.KnownExploited ? 10 : 0),
                    $"{s.Product} {s.Version} (port {s.Port}) : {worst.CveId}, {RiskScorer.SeverityText(worst.Severity)}"
                    + (worst.CvssScore is double c ? $" (CVSS {c:0.0})" : "")
                    + (worst.KnownExploited ? ", exploitée activement" : "")
                    + (s.Vulnerabilities.Count > 1 ? $", {s.Vulnerabilities.Count} CVE au total" : "")));
            }
            else if (scorer.Rules.RuleFor(s.Port) is { Points: > 0 } rule)
            {
                issues.Add((rule.Points, $"port {s.Port} ({rule.Label}) ouvert : {rule.Reason}"));
            }
        }
        return issues.OrderByDescending(i => i.Weight).Take(4).Select(i => i.Text).ToList();
    }

    // --- Outils ---------------------------------------------------------------------------------

    public static string LevelText(RiskLevel level) => level switch
    {
        RiskLevel.Low => "faible",
        RiskLevel.Medium => "moyen",
        RiskLevel.High => "élevé",
        RiskLevel.Critical => "critique",
        _ => level.ToString(),
    };

    private static string? Truncate(string? text, int max) =>
        text == null || text.Length <= max ? text : text[..max].TrimEnd() + "…";
}
