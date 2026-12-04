using System.Text;
using RiskMap.Analysis.Scoring;
using RiskMap.Core.Models;

namespace RiskMap.Analysis.Ai;

/// <summary>
/// Synthèse rédigée par des règles, sans IA : utilisée quand l'IA est désactivée ou ne répond pas.
/// Elle suit les mêmes principes (potentiellement vulnérable, masqué ≠ sûr) et rien ne quitte l'ordinateur.
/// Elle est toujours présentée comme « automatique », jamais comme une synthèse d'IA.
/// </summary>
public sealed class RuleBasedSummaryProvider : ISummaryProvider
{
    public const string SourceName = "Synthèse automatique (sans IA)";

    private readonly RiskRules _rules;
    private readonly RiskScorer _scorer;

    public RuleBasedSummaryProvider(RiskRules rules)
    {
        _rules = rules;
        _scorer = new RiskScorer(rules);
    }

    public string Name => SourceName;

    public bool SendsDataOutside => false;

    public Task<AiText> SummarizeAsync(Host host, CancellationToken ct) =>
        Task.FromResult(new AiText(ForHost(host), Name, false));

    public Task<AiText> SummarizeNetworkAsync(ScanResult result, CancellationToken ct) =>
        Task.FromResult(new AiText(ForNetwork(result), Name, false));

    // --- Une machine ----------------------------------------------------------------------------

    public string ForHost(Host host)
    {
        if (host.Services.Count == 0) return NoServices(host);

        var sb = new StringBuilder();
        var os = host.Os.Name == null
            ? "Machine au système non déterminé"
            : $"Machine {host.Os.Name}" + (host.Os.Confidence < 60 ? $" (estimation, confiance {host.Os.Confidence} %)" : "");
        var ports = host.Services.OrderBy(s => s.Port).Select(Describe);
        sb.Append($"{os}, {host.Services.Count} port(s) ouvert(s) : {string.Join(", ", ports)}. ");

        if (host.Risk != null)
            sb.Append($"Niveau de risque {PromptBuilder.LevelText(host.Risk.Level)} (score {host.Risk.Score}). ");

        var withCves = host.Services
            .Where(s => s.Vulnerabilities.Count > 0)
            .OrderByDescending(s => _scorer.PointsFor(_scorer.WorstOf(s.Vulnerabilities)!))
            .ToList();
        if (withCves.Count > 0)
        {
            var s = withCves[0];
            var worst = _scorer.WorstOf(s.Vulnerabilities)!;
            sb.Append($"Le point le plus préoccupant est {s.Product} {s.Version} (port {s.Port}), potentiellement touché par {CveText(worst)}");
            if (s.Vulnerabilities.Count > 1) sb.Append($" et {s.Vulnerabilities.Count - 1} autre(s) CVE");
            sb.Append(". ");
            if (withCves.Count > 1) sb.Append($"{withCves.Count - 1} autre(s) service(s) ont aussi des CVE connues pour leur version. ");
            sb.Append("« Potentiellement » car un système peut corriger une faille sans changer de numéro de version. ");
        }

        var risky = host.Services
            .Select(s => (Service: s, Rule: _rules.RuleFor(s.Port)))
            .Where(x => x.Rule is { Points: >= 15 })
            .Select(x => $"{x.Rule!.Label} (port {x.Service.Port})")
            .ToList();
        if (risky.Count > 0)
            sb.Append($"Services risqués par nature : {string.Join(", ", risky)}. ");

        var hidden = host.Services.Where(s => s.VersionState == InfoState.Hidden)
            .Select(s => $"{s.Product ?? s.Name} (port {s.Port})").ToList();
        if (hidden.Count > 0)
            sb.Append($"Version masquée : {string.Join(", ", hidden)}. C'est une bonne pratique, mais le risque de ces services reste inconnu, pas faible. ");

        var undetermined = host.Services.Count(s => s.VersionState == InfoState.Undetermined);
        if (undetermined > 0)
            sb.Append($"{undetermined} service(s) n'annoncent pas de version lisible par l'outil : on ne peut rien en conclure. ");

        sb.Append("\n\nCorrectifs prioritaires :");
        var actions = Actions(host).Take(5).ToList();
        if (actions.Count == 0)
            sb.Append("\n1. Aucune action urgente identifiée : garder les systèmes à jour et refaire un scan régulièrement.");
        for (var i = 0; i < actions.Count; i++)
            sb.Append($"\n{i + 1}. {actions[i].Text}");

        return sb.ToString().Trim();
    }

    /// <summary>Les actions à mener sur une machine, la plus urgente d'abord.</summary>
    public List<(int Weight, string Text)> Actions(Host host)
    {
        var actions = new List<(int Weight, string Text)>();
        foreach (var s in host.Services.OrderBy(s => s.Port))
        {
            var rule = _rules.RuleFor(s.Port);
            var worst = _scorer.WorstOf(s.Vulnerabilities);
            if (worst != null)
            {
                var text = $"Mettre à jour ou désactiver {s.Product} {s.Version} (port {s.Port}), potentiellement touché par {CveText(worst)}.";
                if (rule is { Points: > 0, Advice: { } advice }) text += $" Conseil : {advice}.";
                actions.Add((_scorer.PointsFor(worst) + (worst.KnownExploited ? 10 : 0) + (rule?.Points ?? 0), text));
            }
            else if (rule is { Points: > 0 })
            {
                var advice = rule.Advice ?? "fermer ou filtrer ce port s'il n'est pas indispensable";
                actions.Add((rule.Points, $"Port {s.Port} ({rule.Label}) : {advice}. Risque : {rule.Reason}."));
            }
            else if (s.VersionState == InfoState.Hidden && s.Product != null)
            {
                actions.Add((1, $"Vérifier sur la machine que {s.Product} (port {s.Port}) est à jour : sa version est masquée, le scan ne peut pas le confirmer."));
            }
        }
        return actions.OrderByDescending(a => a.Weight).ToList();
    }

    public static string NoServices(Host host) =>
        "Aucun des ports testés n'est ouvert sur cette machine : elle répond sur le réseau"
        + (host.Ttl == null ? " (trouvée par ARP)" : "")
        + " mais n'expose aucun service courant. Rien à corriger côté services ; garder le système à jour.";

    // --- Tout le réseau -------------------------------------------------------------------------

    public string ForNetwork(ScanResult result)
    {
        var sb = new StringBuilder();
        var levels = new[] { RiskLevel.Critical, RiskLevel.High, RiskLevel.Medium, RiskLevel.Low }
            .Select(l => (Level: l, Count: result.Hosts.Count(h => h.Risk?.Level == l)))
            .Where(x => x.Count > 0)
            .Select(x => $"{x.Count} en risque {PromptBuilder.LevelText(x.Level)}");
        sb.Append($"{result.Hosts.Count} machine(s) analysée(s) sur {result.Target} : {string.Join(", ", levels)}. ");

        var cves = result.Hosts.SelectMany(h => h.Services).SelectMany(s => s.Vulnerabilities).ToList();
        var distinct = cves.Select(v => v.CveId).Distinct().Count();
        if (distinct > 0)
        {
            var critical = cves.Where(v => v.Severity == "CRITICAL").Select(v => v.CveId).Distinct().Count();
            var exploited = cves.Where(v => v.KnownExploited).Select(v => v.CveId).Distinct().Count();
            sb.Append($"{distinct} CVE potentielle(s) distincte(s), dont {critical} critique(s)");
            if (exploited > 0) sb.Append($" et {exploited} activement exploitée(s)");
            sb.Append(". ");
        }
        else
        {
            sb.Append("Aucune CVE connue pour les versions identifiées. ");
        }

        var unknown = result.Hosts.SelectMany(h => h.Services).Count(s => s.VersionState != InfoState.Identified);
        if (unknown > 0)
            sb.Append($"{unknown} service(s) n'ont pas pu être vérifiés (version masquée ou non déterminée) : le risque réel peut être plus élevé. ");

        // Les actions les plus importantes du réseau : d'abord la plus urgente de chaque machine à risque,
        // puis les suivantes par ordre d'importance, jusqu'à six.
        var all = result.Hosts
            .SelectMany(h => Actions(h).Select((a, rank) => (Host: h, a.Weight, a.Text, Rank: rank)))
            .Where(x => x.Weight > 1)
            .ToList();
        var priorities = all.Where(x => x.Rank == 0).OrderByDescending(x => x.Weight).Take(6).ToList();
        priorities.AddRange(all.Where(x => x.Rank > 0).OrderByDescending(x => x.Weight).Take(6 - priorities.Count));
        priorities = priorities.OrderByDescending(x => x.Weight).ToList();

        sb.Append("\n\nPriorités pour le réseau :");
        if (priorities.Count == 0)
            sb.Append("\n1. Aucune action urgente identifiée : garder les systèmes à jour et refaire un scan régulièrement.");
        for (var i = 0; i < priorities.Count; i++)
        {
            var h = priorities[i].Host;
            var name = string.IsNullOrEmpty(h.Hostname) ? h.IpAddress : $"{h.IpAddress} ({h.Hostname})";
            sb.Append($"\n{i + 1}. {name} : {priorities[i].Text}");
        }
        return sb.ToString().Trim();
    }

    // --- Outils ---------------------------------------------------------------------------------

    private static string Describe(Service s)
    {
        var what = s.Product != null ? $"{s.Product}{(s.Version != null ? " " + s.Version : "")}" : s.Name ?? "?";
        return $"{s.Port} ({what})";
    }

    private static string CveText(Vulnerability v) =>
        $"{v.CveId} ({RiskScorer.SeverityText(v.Severity)}"
        + (v.CvssScore is double score ? $", CVSS {score:0.0}" : "")
        + (v.KnownExploited ? ", exploitée activement" : "")
        + ")";
}
