using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using RiskMap.Core.Storage;

namespace RiskMap.Core.Settings;

/// <summary>Où l'IA rédige la synthèse.</summary>
public enum AiMode
{
    /// <summary>Pas d'IA : une synthèse automatique est générée par des règles (rien ne quitte l'ordinateur).</summary>
    Disabled,

    /// <summary>Modèle local (Ollama, LM Studio...) : l'inventaire ne quitte pas l'ordinateur.</summary>
    Local,

    /// <summary>API en ligne compatible OpenAI : l'inventaire est envoyé à un service externe.</summary>
    Api,

    /// <summary>Modèle local en priorité, API en ligne en secours s'il ne répond pas.</summary>
    LocalThenApi,
}

public class AiSettings
{
    public AiMode Mode { get; set; } = AiMode.Local;

    /// <summary>Adresse du serveur local compatible OpenAI. Ollama : http://localhost:11434/v1 ; LM Studio : http://localhost:1234/v1.</summary>
    public string LocalEndpoint { get; set; } = "http://localhost:11434/v1";

    public string LocalModel { get; set; } = "llama3.2";

    /// <summary>Adresse de l'API en ligne compatible OpenAI, ex. https://api.openai.com/v1.</summary>
    public string ApiEndpoint { get; set; } = "https://api.openai.com/v1";

    public string ApiModel { get; set; } = "gpt-4o-mini";

    /// <summary>Clé de l'API, chiffrée pour l'utilisateur Windows courant (DPAPI). Jamais en clair sur le disque.</summary>
    public string? ApiKeyProtected { get; set; }

    /// <summary>Délai maximum d'une réponse. Un modèle local sans carte graphique peut être lent.</summary>
    public int TimeoutSeconds { get; set; } = 180;

    /// <summary>Rédiger aussi une synthèse globale du réseau (en plus d'une par machine).</summary>
    public bool NetworkSummary { get; set; } = true;
}

public class NvdSettings
{
    /// <summary>Clé gratuite de la NVD (50 requêtes / 30 s au lieu de 5), chiffrée (DPAPI).</summary>
    public string? ApiKeyProtected { get; set; }

    /// <summary>Durée de validité du cache local. Au-delà, on redemande à la NVD (et on garde l'ancien si elle ne répond pas).</summary>
    public int CacheDays { get; set; } = 7;

    /// <summary>Hors ligne : n'utiliser que le cache, ne jamais interroger la NVD.</summary>
    public bool Offline { get; set; }
}

public class ScanSettings
{
    public int PingTimeoutMs { get; set; } = 1000;
    public int ConnectTimeoutMs { get; set; } = 1000;

    /// <summary>Longue exprès : sur un labo sans DNS, Telnet, SMTP, MySQL ou ProFTPD saluent après 10 à 20 s.</summary>
    public int BannerTimeoutMs { get; set; } = 25000;

    /// <summary>Sur un réseau local, chercher aussi par ARP les machines qui ne répondent pas au ping (pare-feu Windows).</summary>
    public bool ArpFallback { get; set; } = true;

    /// <summary>Ports supplémentaires à tester, séparés par des virgules (ex. « 8000, 9443 »).</summary>
    public string ExtraPorts { get; set; } = "";
}

/// <summary>
/// Paramètres de RiskMap, partagés par l'application et l'outil en ligne de commande.
/// Enregistrés dans %APPDATA%\RiskMap\settings.json, jamais dans le dépôt Git.
/// Les variables d'environnement RISKMAP_API_KEY et NVD_API_KEY ont priorité sur les clés enregistrées.
/// </summary>
public class RiskMapSettings
{
    public AiSettings Ai { get; set; } = new();
    public NvdSettings Nvd { get; set; } = new();
    public ScanSettings Scan { get; set; } = new();

    /// <summary>Dernier réseau scanné, proposé au prochain lancement.</summary>
    public string? LastTarget { get; set; }

    public static string Folder =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "RiskMap");

    public static string DefaultPath => Path.Combine(Folder, "settings.json");

    /// <summary>Cache des réponses de la NVD : partagé par l'application et l'outil en ligne de commande.</summary>
    public static string NvdCacheFolder =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "RiskMap", "cache", "nvd");

    public static RiskMapSettings Load(string? path = null)
    {
        path ??= DefaultPath;
        try
        {
            return File.Exists(path) ? JsonStore.Load<RiskMapSettings>(path) : new RiskMapSettings();
        }
        catch (Exception)
        {
            return new RiskMapSettings(); // fichier abîmé : on repart des valeurs par défaut
        }
    }

    public void Save(string? path = null) => JsonStore.Save(path ?? DefaultPath, this);

    // --- Clés d'API ---------------------------------------------------------

    [JsonIgnore]
    public string? AiApiKey
    {
        get => FirstNonEmpty(Environment.GetEnvironmentVariable("RISKMAP_API_KEY"), SecretProtector.Unprotect(Ai.ApiKeyProtected));
        set => Ai.ApiKeyProtected = SecretProtector.Protect(value);
    }

    [JsonIgnore]
    public string? NvdApiKey
    {
        get => FirstNonEmpty(Environment.GetEnvironmentVariable("NVD_API_KEY"), SecretProtector.Unprotect(Nvd.ApiKeyProtected));
        set => Nvd.ApiKeyProtected = SecretProtector.Protect(value);
    }

    /// <summary>Vrai si la clé vient d'une variable d'environnement (l'interface ne peut pas la modifier).</summary>
    public static bool IsFromEnvironment(string variable) =>
        !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(variable));

    private static string? FirstNonEmpty(params string?[] values) =>
        values.FirstOrDefault(v => !string.IsNullOrWhiteSpace(v))?.Trim();
}

/// <summary>
/// Chiffre les clés d'API avec DPAPI (Windows) : seul l'utilisateur Windows qui les a enregistrées peut les relire.
/// Sur un autre système, les clés ne sont pas enregistrées (utiliser les variables d'environnement).
/// </summary>
public static class SecretProtector
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("RiskMap.Settings.v1");

    public static string? Protect(string? secret)
    {
        if (string.IsNullOrWhiteSpace(secret) || !OperatingSystem.IsWindows()) return null;
        var data = ProtectedData.Protect(Encoding.UTF8.GetBytes(secret.Trim()), Entropy, DataProtectionScope.CurrentUser);
        return Convert.ToBase64String(data);
    }

    public static string? Unprotect(string? stored)
    {
        if (string.IsNullOrWhiteSpace(stored) || !OperatingSystem.IsWindows()) return null;
        try
        {
            var data = ProtectedData.Unprotect(Convert.FromBase64String(stored), Entropy, DataProtectionScope.CurrentUser);
            return Encoding.UTF8.GetString(data);
        }
        catch (Exception)
        {
            return null; // enregistrée par un autre utilisateur ou sur une autre machine
        }
    }
}
