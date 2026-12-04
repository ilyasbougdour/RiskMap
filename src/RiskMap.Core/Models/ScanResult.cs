namespace RiskMap.Core.Models;

/// <summary>Résultat complet d'un scan : c'est ce qui est enregistré en JSON et affiché par l'interface.</summary>
public class ScanResult
{
    /// <summary>Réseau scanné, par exemple « 192.168.56.0/24 ».</summary>
    public string Target { get; set; } = "";

    public DateTime StartedAt { get; set; }

    public DateTime? FinishedAt { get; set; }

    public List<Host> Hosts { get; set; } = new();

    /// <summary>Synthèse globale du réseau rédigée par l'IA : ce qui a été trouvé et quoi corriger en premier.</summary>
    public string? AiSummary { get; set; }

    /// <summary>Qui a rédigé la synthèse globale (même format que Host.AiSummarySource).</summary>
    public string? AiSummarySource { get; set; }

    /// <summary>
    /// Vrai si l'inventaire a été envoyé à un service d'IA en ligne.
    /// Le rapport et l'interface l'affichent clairement.
    /// </summary>
    public bool AiDataSentOutside { get; set; }
}
