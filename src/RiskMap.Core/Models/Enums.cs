namespace RiskMap.Core.Models;

/// <summary>
/// État d'une information (version d'un service, système d'exploitation).
/// On distingue « masqué » (choix de l'administrateur) et « non déterminé » (échec de notre outil).
/// </summary>
public enum InfoState
{
    /// <summary>Notre outil n'a pas réussi à lire l'information. Cela ne dit rien sur la machine.</summary>
    Undetermined,

    /// <summary>L'information est connue.</summary>
    Identified,

    /// <summary>Le service répond mais cache volontairement sa version. Bonne pratique, mais le risque reste inconnu.</summary>
    Hidden,
}

/// <summary>Niveau de risque d'une machine : faible / moyen / élevé / critique.</summary>
public enum RiskLevel
{
    Low,
    Medium,
    High,
    Critical,
}

/// <summary>
/// Résultat de la recherche de CVE pour un service.
/// Permet de distinguer « aucune CVE connue » de « recherche impossible ».
/// </summary>
public enum CveLookupState
{
    /// <summary>Pas de recherche : la version est masquée ou non déterminée.</summary>
    NotSearched,

    /// <summary>Recherche faite (NVD ou cache) : la liste des CVE est fiable, même vide.</summary>
    Done,

    /// <summary>Logiciel et version connus, mais absents de notre table de correspondance avec la NVD.</summary>
    NotListed,

    /// <summary>La NVD n'a pas répondu et rien n'était en cache : on ne sait pas.</summary>
    Failed,
}
