using RiskMap.Core.Models;
using RiskMap.Core.Storage;

namespace RiskMap.Analysis.Scoring;

/// <summary>Contenu du fichier rules/port-rules.json (modifiable sans toucher au code).</summary>
public class RiskRules
{
    public List<PortRule> PortRules { get; set; } = new();

    public CvePoints CvePoints { get; set; } = new();

    public LevelThresholds Levels { get; set; } = new();

    public static RiskRules Load(string path) => JsonStore.Load<RiskRules>(path);

    /// <summary>Chemin habituel : à côté de l'exécutable (le fichier y est copié à la compilation).</summary>
    public static string DefaultPath => Path.Combine(AppContext.BaseDirectory, "rules", "port-rules.json");

    /// <summary>Lit le fichier de règles ; s'il manque, on prend les valeurs du cahier des charges pour ne jamais bloquer.</summary>
    public static RiskRules LoadOrDefault(string? path = null)
    {
        path ??= DefaultPath;
        return File.Exists(path) ? Load(path) : Default();
    }

    /// <summary>Les valeurs de départ du cahier des charges.</summary>
    public static RiskRules Default() => new()
    {
        PortRules =
        {
            new PortRule { Port = 21, Label = "FTP", Points = 20, Reason = "transfert non chiffré" },
            new PortRule { Port = 22, Label = "SSH", Points = 0, Reason = "protocole sécurisé" },
            new PortRule { Port = 23, Label = "Telnet", Points = 30, Reason = "mots de passe envoyés en clair" },
            new PortRule { Port = 445, Label = "SMB", Points = 25, Reason = "faille connue (ex. WannaCry)" },
        },
        CvePoints = new CvePoints { Critical = 40, High = 25, Medium = 10, Low = 0 },
        Levels = new LevelThresholds { Medium = 20, High = 40, Critical = 70 },
    };

    public PortRule? RuleFor(int port) => PortRules.FirstOrDefault(r => r.Port == port);

    /// <summary>La méthode de calcul en phrases, pour la fin du rapport (reprend les valeurs du fichier en vigueur).</summary>
    public IEnumerable<string> Describe()
    {
        yield return "Score d'une machine = points des ports ouverts + points de la CVE la plus grave de chaque service "
                     + "(un service se corrige en une fois : additionner ses dizaines de CVE n'aurait pas de sens).";
        var risky = PortRules.Where(r => r.Points > 0).OrderByDescending(r => r.Points).ThenBy(r => r.Port)
            .Select(r => $"{r.Label} {r.Port} : +{r.Points}");
        yield return "Points par port ouvert (fichier rules/port-rules.json) : " + string.Join(", ", risky) + ".";
        yield return $"Points par CVE selon sa gravité CVSS : critique (9 à 10) +{CvePoints.Critical}, élevée (7 à 8,9) +{CvePoints.High}, "
                     + $"moyenne (4 à 6,9) +{CvePoints.Medium}, faible +{CvePoints.Low}.";
        yield return $"Niveaux : faible en dessous de {Levels.Medium} points, moyen à partir de {Levels.Medium}, "
                     + $"élevé à partir de {Levels.High}, critique à partir de {Levels.Critical}.";
    }
}

public class PortRule
{
    public int Port { get; set; }

    /// <summary>Nom affiché, ex. « Telnet ».</summary>
    public string Label { get; set; } = "";

    public int Points { get; set; }

    public string Reason { get; set; } = "";

    /// <summary>Correctif conseillé, ex. « remplacer par SSH ». Repris dans la synthèse.</summary>
    public string? Advice { get; set; }
}

/// <summary>Points ajoutés selon la gravité d'une CVE.</summary>
public class CvePoints
{
    public int Critical { get; set; }
    public int High { get; set; }
    public int Medium { get; set; }
    public int Low { get; set; }
}

/// <summary>Score minimum pour chaque niveau (en dessous de Medium : faible).</summary>
public class LevelThresholds
{
    public int Medium { get; set; }
    public int High { get; set; }
    public int Critical { get; set; }
}

/// <summary>
/// Calcule le score de risque d'une machine : règles de ports + CVE.
///
/// Règle pour les CVE : par service, seule la CVE la plus grave compte.
/// Apache 2.2.8 a plus de 100 CVE : tout additionner ferait exploser le score sans rien dire de plus
/// (un service vulnérable se corrige en une fois, par une mise à jour). Les autres CVE sont citées dans le détail.
///
/// Les versions masquées ou non déterminées n'ajoutent pas de points, mais elles sont signalées :
/// leur risque est inconnu, pas faible.
/// </summary>
public class RiskScorer
{
    private readonly RiskRules _rules;

    public RiskScorer(RiskRules rules) => _rules = rules;

    public RiskRules Rules => _rules;

    public RiskAssessment Score(Host host)
    {
        var factors = new List<RiskFactor>();
        var unknown = new List<string>();

        foreach (var service in host.Services.OrderBy(s => s.Port))
        {
            // 1. Règle du port
            if (_rules.RuleFor(service.Port) is { } rule)
            {
                factors.Add(new RiskFactor
                {
                    Source = "port",
                    Points = rule.Points,
                    Reason = $"Port {service.Port} ({rule.Label}) : {rule.Reason}",
                });
            }

            // 2. CVE : la plus grave du service
            var worst = WorstOf(service.Vulnerabilities);
            if (worst != null)
            {
                var others = service.Vulnerabilities.Count - 1;
                factors.Add(new RiskFactor
                {
                    Source = "cve",
                    Points = PointsFor(worst),
                    Reason = $"{worst.CveId} ({SeverityText(worst.Severity)}"
                             + (worst.CvssScore is double score ? $", CVSS {score:0.0}" : "")
                             + (worst.KnownExploited ? ", exploitée activement" : "")
                             + $") sur {service.Product} {service.Version} (port {service.Port})"
                             + (others > 0 ? $", et {others} autre(s) CVE sur ce service" : ""),
                });
                continue;
            }

            // 3. Ce qu'on ne peut pas vérifier
            var label = service.Product ?? service.Name ?? "service";
            switch (service.VersionState)
            {
                case InfoState.Hidden:
                    unknown.Add($"{service.Port} ({label}, version masquée)");
                    break;
                case InfoState.Undetermined:
                    unknown.Add($"{service.Port} ({label}, version non déterminée)");
                    break;
                case InfoState.Identified when service.CveLookup == CveLookupState.Failed:
                    unknown.Add($"{service.Port} ({label} {service.Version}, recherche de CVE impossible)");
                    break;
                case InfoState.Identified when service.CveLookup == CveLookupState.NotListed:
                    unknown.Add($"{service.Port} ({label} {service.Version}, absent de la base NVD de l'outil)");
                    break;
            }
        }

        if (unknown.Count > 0)
        {
            factors.Add(new RiskFactor
            {
                Source = "unknown",
                Points = 0,
                Reason = "CVE non vérifiables, risque réel inconnu (pas forcément faible) : port " + string.Join(", port ", unknown),
            });
        }

        var total = factors.Sum(f => f.Points);
        return new RiskAssessment { Score = total, Level = LevelFor(total), Factors = factors };
    }

    public RiskLevel LevelFor(int score) =>
        score >= _rules.Levels.Critical ? RiskLevel.Critical
        : score >= _rules.Levels.High ? RiskLevel.High
        : score >= _rules.Levels.Medium ? RiskLevel.Medium
        : RiskLevel.Low;

    /// <summary>Points d'une CVE selon son score CVSS : critique (9-10), élevée (7-8,9), moyenne (4-6,9), faible.</summary>
    public int PointsFor(Vulnerability v) => v.CvssScore switch
    {
        >= 9.0 => _rules.CvePoints.Critical,
        >= 7.0 => _rules.CvePoints.High,
        >= 4.0 => _rules.CvePoints.Medium,
        > 0 => _rules.CvePoints.Low,
        _ => 0, // pas encore notée par la NVD
    };

    /// <summary>La CVE qui pèse le plus : la plus grave, puis celle exploitée activement, puis le score le plus haut.</summary>
    public Vulnerability? WorstOf(IEnumerable<Vulnerability> vulnerabilities) => vulnerabilities
        .OrderByDescending(PointsFor)
        .ThenByDescending(v => v.KnownExploited)
        .ThenByDescending(v => v.CvssScore ?? 0)
        .FirstOrDefault();

    public static string SeverityText(string? severity) => severity switch
    {
        "CRITICAL" => "critique",
        "HIGH" => "élevée",
        "MEDIUM" => "moyenne",
        "LOW" => "faible",
        _ => "gravité non notée",
    };
}
