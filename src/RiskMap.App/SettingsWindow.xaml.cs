using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using RiskMap.Analysis.Ai;
using RiskMap.Core.Settings;
using RiskMap.Scanner;

namespace RiskMap.App;

/// <summary>
/// Paramètres : choix de l'IA (locale, en ligne, les deux, aucune), clé NVD et cache, délais du scan.
/// Les clés d'API sont chiffrées pour l'utilisateur Windows (jamais en clair, jamais dans le dépôt).
/// </summary>
public partial class SettingsWindow : Window
{
    /// <summary>Un service d'IA connu : choisir le fournisseur remplit l'adresse et un modèle conseillé.</summary>
    public sealed record AiPreset(string Name, string? Endpoint, string? Model);

    private static readonly AiPreset[] ApiPresets =
    {
        new("Google Gemini (AI Studio)", "https://generativelanguage.googleapis.com/v1beta/openai", "gemini-2.5-flash"),
        new("OpenAI", "https://api.openai.com/v1", "gpt-4o-mini"),
        new("Mistral AI", "https://api.mistral.ai/v1", "mistral-small-latest"),
        new("Groq", "https://api.groq.com/openai/v1", "llama-3.3-70b-versatile"),
        new("OpenRouter", "https://openrouter.ai/api/v1", "openai/gpt-4o-mini"),
        new("DeepSeek", "https://api.deepseek.com/v1", "deepseek-chat"),
        new("Autre (compatible OpenAI)", null, null),
    };

    private static readonly AiPreset[] LocalPresets =
    {
        new("Ollama", "http://localhost:11434/v1", "llama3.2"),
        new("LM Studio", "http://localhost:1234/v1", null),
        new("Autre (compatible OpenAI)", null, null),
    };

    private readonly RiskMapSettings _settings;
    private bool _clearApiKey, _clearNvdKey, _loading;

    public SettingsWindow(RiskMapSettings settings)
    {
        InitializeComponent();
        _settings = settings;
        _loading = true;
        Load();
        _loading = false;
    }

    private void Load()
    {
        var ai = _settings.Ai;
        ApiPreset.ItemsSource = ApiPresets;
        ApiPreset.SelectedItem = Matching(ApiPresets, ai.ApiEndpoint);
        LocalPreset.ItemsSource = LocalPresets;
        LocalPreset.SelectedItem = Matching(LocalPresets, ai.LocalEndpoint);
        (ai.Mode switch
        {
            AiMode.Api => ModeApi,
            AiMode.LocalThenApi => ModeLocalThenApi,
            AiMode.Disabled => ModeDisabled,
            _ => ModeLocal,
        }).IsChecked = true;

        LocalEndpoint.Text = ai.LocalEndpoint;
        LocalModel.Text = ai.LocalModel;
        ApiEndpoint.Text = ai.ApiEndpoint;
        ApiModel.Text = ai.ApiModel;
        AiTimeout.Text = ai.TimeoutSeconds.ToString();
        NetworkSummary.IsChecked = ai.NetworkSummary;
        ApiKeyInfo.Text = KeyInfo("RISKMAP_API_KEY", ai.ApiKeyProtected);

        NvdKeyInfo.Text = KeyInfo("NVD_API_KEY", _settings.Nvd.ApiKeyProtected)
                          + " Clé gratuite : nvd.nist.gov/developers/request-an-api-key";
        CacheDays.Text = _settings.Nvd.CacheDays.ToString();
        Offline.IsChecked = _settings.Nvd.Offline;
        UpdateCacheInfo();

        PingTimeout.Text = _settings.Scan.PingTimeoutMs.ToString();
        ConnectTimeout.Text = _settings.Scan.ConnectTimeoutMs.ToString();
        BannerTimeout.Text = (_settings.Scan.BannerTimeoutMs / 1000).ToString();
        ArpFallback.IsChecked = _settings.Scan.ArpFallback;
        ExtraPorts.Text = _settings.Scan.ExtraPorts;
        PortsInfo.Text = $"Séparés par des virgules (ex. 8001, 9090). Ports testés par défaut ({TcpPortScanner.DefaultPorts.Count}) : "
                         + string.Join(", ", TcpPortScanner.DefaultPorts.Keys.OrderBy(p => p)) + ".";
    }

    private static string KeyInfo(string variable, string? stored) =>
        RiskMapSettings.IsFromEnvironment(variable)
            ? $"Clé lue dans la variable d'environnement {variable} (prioritaire)."
            : stored != null ? "Une clé est enregistrée (chiffrée). Laisser vide pour la garder." : "Aucune clé enregistrée.";

    /// <summary>Le fournisseur dont l'adresse correspond, sinon « Autre ».</summary>
    private static AiPreset Matching(AiPreset[] presets, string endpoint)
    {
        try
        {
            var current = ChatSummaryProvider.NormalizeEndpoint(endpoint);
            return presets.FirstOrDefault(p => p.Endpoint != null && ChatSummaryProvider.NormalizeEndpoint(p.Endpoint) == current) ?? presets[^1];
        }
        catch (ArgumentException)
        {
            return presets[^1];
        }
    }

    private void ApiPreset_SelectionChanged(object sender, SelectionChangedEventArgs e) =>
        ApplyPreset(ApiPreset.SelectedItem as AiPreset, ApiEndpoint, ApiModel, ApiTestResult);

    private void LocalPreset_SelectionChanged(object sender, SelectionChangedEventArgs e) =>
        ApplyPreset(LocalPreset.SelectedItem as AiPreset, LocalEndpoint, LocalModel, LocalTestResult);

    private void ApplyPreset(AiPreset? preset, TextBox endpoint, TextBox model, TextBlock testResult)
    {
        if (_loading || preset?.Endpoint == null) return;
        endpoint.Text = preset.Endpoint;
        if (preset.Model != null) model.Text = preset.Model;
        testResult.Text = "";
    }

    private void Mode_Changed(object sender, RoutedEventArgs e)
    {
        if (LocalGroup == null || ApiGroup == null) return; // pendant InitializeComponent
        LocalGroup.IsEnabled = ModeLocal.IsChecked == true || ModeLocalThenApi.IsChecked == true;
        ApiGroup.IsEnabled = ModeApi.IsChecked == true || ModeLocalThenApi.IsChecked == true;
    }

    // --- Tests de connexion --------------------------------------------------------------------------

    private async void TestLocal_Click(object sender, RoutedEventArgs e) =>
        await TestAsync(LocalTestResult, () => new LocalSummaryProvider(LocalEndpoint.Text, LocalModel.Text, Timeout()));

    private async void TestApi_Click(object sender, RoutedEventArgs e) =>
        await TestAsync(ApiTestResult, () => new ApiSummaryProvider(ApiEndpoint.Text, ApiModel.Text, CurrentApiKey(), Timeout()));

    private async Task TestAsync(TextBlock output, Func<ChatSummaryProvider> create)
    {
        output.Foreground = System.Windows.Media.Brushes.Gray;
        output.Text = "Test en cours...";
        try
        {
            var provider = create();
            using var cts = new CancellationTokenSource(Timeout());
            var (answer, elapsed) = await provider.TestAsync(cts.Token);
            output.Foreground = System.Windows.Media.Brushes.DarkGreen;
            output.Text = $"Réponse en {elapsed.TotalSeconds:0.0} s ({provider.Endpoint}) : « {Shorten(answer, 40)} »"
                          + (provider.SendsDataOutside ? " — service hors de l'ordinateur." : " — local.");
        }
        catch (Exception ex)
        {
            output.Foreground = System.Windows.Media.Brushes.Firebrick;
            output.Text = "Échec : " + ex.Message;
        }
    }

    private TimeSpan Timeout() =>
        TimeSpan.FromSeconds(int.TryParse(AiTimeout.Text, out var s) ? Math.Clamp(s, 10, 900) : 180);

    private string? CurrentApiKey() =>
        ApiKey.Password.Length > 0 ? ApiKey.Password : _clearApiKey ? null : _settings.AiApiKey;

    private static string Shorten(string text, int max) => text.Length <= max ? text : text[..max] + "…";

    // --- Clés et cache -------------------------------------------------------------------------------

    private void ClearApiKey_Click(object sender, RoutedEventArgs e)
    {
        ApiKey.Clear();
        _clearApiKey = true;
        ApiKeyInfo.Text = "La clé enregistrée sera supprimée.";
    }

    private void ClearNvdKey_Click(object sender, RoutedEventArgs e)
    {
        NvdKey.Clear();
        _clearNvdKey = true;
        NvdKeyInfo.Text = "La clé enregistrée sera supprimée.";
    }

    private void UpdateCacheInfo()
    {
        var folder = RiskMapSettings.NvdCacheFolder;
        var files = Directory.Exists(folder) ? Directory.GetFiles(folder, "*.json") : Array.Empty<string>();
        var size = files.Sum(f => new FileInfo(f).Length);
        CacheInfo.Text = $"{folder}\n{files.Length} réponse(s) gardée(s), {size / 1024.0 / 1024.0:0.0} Mo.";
    }

    private void OpenCache_Click(object sender, RoutedEventArgs e)
    {
        Directory.CreateDirectory(RiskMapSettings.NvdCacheFolder);
        Process.Start(new ProcessStartInfo(RiskMapSettings.NvdCacheFolder) { UseShellExecute = true });
    }

    private void ClearCache_Click(object sender, RoutedEventArgs e)
    {
        var answer = MessageBox.Show(this, "Supprimer toutes les réponses de la NVD gardées en cache ?\nLe prochain scan les redemandera (il faut une connexion Internet).",
            "Vider le cache", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No);
        if (answer != MessageBoxResult.Yes) return;
        if (Directory.Exists(RiskMapSettings.NvdCacheFolder))
            foreach (var file in Directory.GetFiles(RiskMapSettings.NvdCacheFolder, "*.json")) File.Delete(file);
        UpdateCacheInfo();
    }

    // --- Enregistrement ------------------------------------------------------------------------------

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        ErrorText.Text = "";
        if (!TryInt(AiTimeout, 10, 900, "Délai de l'IA", out var aiTimeout)
            || !TryInt(CacheDays, 1, 365, "Durée du cache", out var cacheDays)
            || !TryInt(PingTimeout, 100, 10000, "Délai du ping", out var pingTimeout)
            || !TryInt(ConnectTimeout, 100, 10000, "Délai de connexion", out var connectTimeout)
            || !TryInt(BannerTimeout, 1, 120, "Attente des bannières", out var bannerTimeout))
            return;

        var mode = ModeApi.IsChecked == true ? AiMode.Api
            : ModeLocalThenApi.IsChecked == true ? AiMode.LocalThenApi
            : ModeDisabled.IsChecked == true ? AiMode.Disabled
            : AiMode.Local;

        // Adresses vérifiées seulement si elles servent.
        try
        {
            if (mode is AiMode.Local or AiMode.LocalThenApi) ChatSummaryProvider.NormalizeEndpoint(LocalEndpoint.Text);
            if (mode is AiMode.Api or AiMode.LocalThenApi) ChatSummaryProvider.NormalizeEndpoint(ApiEndpoint.Text);
        }
        catch (ArgumentException ex)
        {
            ErrorText.Text = ex.Message;
            return;
        }

        var ai = _settings.Ai;
        ai.Mode = mode;
        ai.LocalEndpoint = LocalEndpoint.Text.Trim();
        ai.LocalModel = LocalModel.Text.Trim();
        ai.ApiEndpoint = ApiEndpoint.Text.Trim();
        ai.ApiModel = ApiModel.Text.Trim();
        ai.TimeoutSeconds = aiTimeout;
        ai.NetworkSummary = NetworkSummary.IsChecked == true;
        if (ApiKey.Password.Length > 0) _settings.AiApiKey = ApiKey.Password;
        else if (_clearApiKey) ai.ApiKeyProtected = null;

        if (NvdKey.Password.Length > 0) _settings.NvdApiKey = NvdKey.Password;
        else if (_clearNvdKey) _settings.Nvd.ApiKeyProtected = null;
        _settings.Nvd.CacheDays = cacheDays;
        _settings.Nvd.Offline = Offline.IsChecked == true;

        _settings.Scan.PingTimeoutMs = pingTimeout;
        _settings.Scan.ConnectTimeoutMs = connectTimeout;
        _settings.Scan.BannerTimeoutMs = bannerTimeout * 1000;
        _settings.Scan.ArpFallback = ArpFallback.IsChecked == true;
        _settings.Scan.ExtraPorts = ExtraPorts.Text.Trim();

        try
        {
            _settings.Save();
        }
        catch (Exception ex)
        {
            ErrorText.Text = $"Impossible d'enregistrer : {ex.Message}";
            return;
        }
        DialogResult = true;
    }

    private bool TryInt(TextBox box, int min, int max, string label, out int value)
    {
        if (int.TryParse(box.Text.Trim(), out value) && value >= min && value <= max) return true;
        ErrorText.Text = $"{label} : entrez un nombre entre {min} et {max}.";
        box.Focus();
        return false;
    }
}
