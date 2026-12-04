using System.Diagnostics;
using System.IO;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Navigation;
using Microsoft.Win32;
using RiskMap.Analysis.Ai;
using RiskMap.Analysis.Scoring;
using RiskMap.Core.Models;
using RiskMap.Core.Pipeline;
using RiskMap.Core.Reports;
using RiskMap.Core.Settings;
using RiskMap.Core.Storage;

namespace RiskMap.App;

/// <summary>
/// Fenêtre principale — responsable : Ilyass.
/// Liste des machines à gauche ; tableau de bord, carte, détail et journal à droite.
/// </summary>
public partial class MainWindow : Window
{
    private ScanResult? _result;
    private CancellationTokenSource? _cts;
    private RiskMapSettings _settings = RiskMapSettings.Load();

    /// <summary>Services d'IA en ligne pour lesquels l'utilisateur a déjà accepté l'envoi des données (pendant cette session).</summary>
    private readonly HashSet<string> _acceptedOutside = new(StringComparer.OrdinalIgnoreCase);

    public MainWindow()
    {
        InitializeComponent();
        FitToScreen();
        FillNetworks();
        UpdateAiBadge();
        DemoMode.Checked += (_, _) => UpdateAiBadge();
        DemoMode.Unchecked += (_, _) => UpdateAiBadge();
        Closing += (_, _) => _cts?.Cancel();
    }

    /// <summary>Sur un petit écran (ex. portable 1366 x 768), la fenêtre ne tiendrait pas : on l'ouvre en plein écran.</summary>
    private void FitToScreen()
    {
        var area = SystemParameters.WorkArea;
        if (Width <= area.Width && Height <= area.Height) return;
        Width = Math.Min(Width, area.Width);
        Height = Math.Min(Height, area.Height);
        WindowState = WindowState.Maximized;
    }

    // --- Scan ------------------------------------------------------------------------------------

    private async void Scan_Click(object sender, RoutedEventArgs e)
    {
        var demo = DemoMode.IsChecked == true;
        var target = demo && string.IsNullOrWhiteSpace(TargetBox.Text) ? "192.168.56.0/24" : TargetBox.Text.Trim();
        if (!ScanTarget.TryValidate(target, out var error))
        {
            StatusText.Text = error;
            TargetBox.Focus();
            return;
        }

        if (!demo)
        {
            // Cadre légal : un vrai scan envoie des paquets sur le réseau. On demande une confirmation explicite.
            var answer = MessageBox.Show(this,
                $"Ce scan va réellement interroger les machines de {target}.\n\n" +
                "Confirmez-vous que ce réseau vous appartient ou que vous avez l'autorisation de le scanner ?\n" +
                "(Laboratoire isolé uniquement : jamais le réseau de l'école ni un réseau public.)",
                "Autorisation de scan", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
            if (answer != MessageBoxResult.Yes)
            {
                StatusText.Text = "Scan annulé : autorisation non confirmée.";
                return;
            }
            if (!ConfirmAiDataLeaving()) return;
        }

        _settings.LastTarget = target;
        TrySaveSettings();

        LogList.Items.Clear();
        var progress = new Progress<string>(Report); // revient sur le thread de l'interface
        PipelineStages stages;
        try
        {
            stages = Stages.Create(demo, _settings, progress);
        }
        catch (ArgumentException ex)
        {
            StatusText.Text = $"Paramètres invalides : {ex.Message} (voir « Paramètres… »)";
            return;
        }

        _cts = new CancellationTokenSource();
        SetBusy(true);
        var watch = Stopwatch.StartNew();
        try
        {
            var pipeline = new ScanPipeline(stages) { Percent = new Progress<double>(p => BusyBar.Value = p) };
            var result = await pipeline.RunAsync(target, progress, _cts.Token);
            ShowResult(result);
            var summary = $"Scan terminé en {watch.Elapsed.TotalSeconds:0} s : {result.Hosts.Count} machine(s), " +
                          $"{result.Hosts.Sum(h => h.Services.Count)} port(s) ouvert(s).";
            Report(summary);
            StatusText.Text = summary + (demo ? " (données d'exemple)" : "");
        }
        catch (OperationCanceledException)
        {
            Report("Scan arrêté.");
        }
        catch (ArgumentException ex)
        {
            Report($"Cible refusée : {ex.Message}");
        }
        catch (Exception ex)
        {
            Report($"Erreur : {ex.Message}");
        }
        finally
        {
            SetBusy(false);
            _cts.Dispose();
            _cts = null;
        }
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        _cts?.Cancel();
        StatusText.Text = "Arrêt en cours...";
    }

    /// <summary>Avant d'envoyer l'inventaire à une IA en ligne, on prévient clairement (une fois par service et par session).</summary>
    private bool ConfirmAiDataLeaving()
    {
        ISummaryProvider? provider;
        try
        {
            provider = SummaryProviderFactory.Create(_settings.Ai, _settings.AiApiKey);
        }
        catch (ArgumentException ex)
        {
            StatusText.Text = $"Paramètres de l'IA invalides : {ex.Message}";
            return false;
        }
        if (provider is not { SendsDataOutside: true } || _acceptedOutside.Contains(provider.Name)) return true;

        var fallbackOnly = _settings.Ai.Mode == AiMode.LocalThenApi;
        var answer = MessageBox.Show(this,
            (fallbackOnly
                ? "Si le modèle local ne répond pas, la synthèse sera rédigée par une IA en ligne :\n"
                : "La synthèse sera rédigée par une IA en ligne :\n") +
            $"{provider.Name}\n\n" +
            "L'inventaire du réseau (adresses IP, noms, services, versions, CVE) sera alors envoyé à ce service externe.\n\n" +
            "Continuer ? (Pour que rien ne quitte l'ordinateur : Paramètres → IA locale ou désactivée.)",
            "Données envoyées hors de l'ordinateur", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
        if (answer != MessageBoxResult.Yes)
        {
            StatusText.Text = "Scan annulé : envoi à l'IA en ligne refusé.";
            return false;
        }
        _acceptedOutside.Add(provider.Name);
        return true;
    }

    private void Report(string message)
    {
        StatusText.Text = message;
        LogList.Items.Add($"{DateTime.Now:HH:mm:ss}  {message}");
        if (LogList.Items.Count > 3000) LogList.Items.RemoveAt(0);
        LogList.ScrollIntoView(LogList.Items[^1]);
    }

    // --- Fichiers ----------------------------------------------------------------------------------

    private void Open_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Filter = "Résultat RiskMap (*.json)|*.json" };
        var fixtures = FindFolder("fixtures");
        if (fixtures != null) dialog.InitialDirectory = fixtures;
        if (dialog.ShowDialog(this) != true) return;
        try
        {
            ShowResult(JsonStore.Load<ScanResult>(dialog.FileName));
            StatusText.Text = $"Ouvert : {dialog.FileName}";
        }
        catch (Exception ex)
        {
            StatusText.Text = $"Impossible d'ouvrir le fichier : {ex.Message}";
        }
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        if (_result == null) return;
        var dialog = new SaveFileDialog { Filter = "Résultat RiskMap (*.json)|*.json", FileName = $"riskmap-{DateTime.Now:yyyy-MM-dd-HHmm}.json" };
        if (dialog.ShowDialog(this) != true) return;
        try
        {
            JsonStore.Save(dialog.FileName, _result);
            StatusText.Text = $"Enregistré : {dialog.FileName}";
        }
        catch (Exception ex)
        {
            StatusText.Text = $"Impossible d'enregistrer : {ex.Message}";
        }
    }

    private void Export_Click(object sender, RoutedEventArgs e)
    {
        if (_result == null) return;
        var dialog = new SaveFileDialog
        {
            Filter = "Rapport HTML (*.html)|*.html",
            FileName = $"rapport-riskmap-{DateTime.Now:yyyy-MM-dd-HHmm}.html",
        };
        if (dialog.ShowDialog(this) != true) return;
        try
        {
            var html = HtmlReport.Generate(_result, RiskRules.LoadOrDefault().Describe());
            File.WriteAllText(dialog.FileName, html, new UTF8Encoding(false));
            StatusText.Text = $"Rapport exporté : {dialog.FileName}";
            Process.Start(new ProcessStartInfo(dialog.FileName) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            StatusText.Text = $"Impossible d'exporter le rapport : {ex.Message}";
        }
    }

    private void Settings_Click(object sender, RoutedEventArgs e)
    {
        var window = new SettingsWindow(RiskMapSettings.Load()) { Owner = this };
        if (window.ShowDialog() != true) return;
        _settings = RiskMapSettings.Load();
        UpdateAiBadge();
        StatusText.Text = "Paramètres enregistrés.";
    }

    private void TrySaveSettings()
    {
        try { _settings.Save(); }
        catch (Exception) { /* paramètres non enregistrables : pas bloquant */ }
    }

    // --- Affichage ---------------------------------------------------------------------------------

    private void ShowResult(ScanResult result)
    {
        _result = result;
        // Les machines les plus à risque en haut ; à score égal, par adresse.
        HostsGrid.ItemsSource = result.Hosts
            .OrderByDescending(h => h.Risk?.Score ?? -1)
            .ThenBy(h => h.IpAddress, IpComparer.Instance)
            .ToList();
        Map.ShowResult(result);
        ShowDashboard(result);
        ShowDetail(null);
        Tabs.SelectedItem = DashboardTab;
        SaveButton.IsEnabled = ExportButton.IsEnabled = true;
    }

    private void ShowDashboard(ScanResult? result)
    {
        DashboardContent.DataContext = result == null ? null : DashboardSummary.From(result);
        NoResultText.Visibility = result == null ? Visibility.Visible : Visibility.Collapsed;
        DashboardContent.Visibility = result == null ? Visibility.Collapsed : Visibility.Visible;
    }

    private void TopHost_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.Tag is Host host)
            Map_HostSelected(this, host); // même comportement qu'un clic sur la carte : sélection + onglet détail
    }

    private void HostsGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        var host = HostsGrid.SelectedItem as Host;
        ShowDetail(host);
        Map.Highlight(host);
    }

    private void Map_HostSelected(object? sender, Host host)
    {
        HostsGrid.SelectedItem = host; // déclenche HostsGrid_SelectionChanged
        HostsGrid.ScrollIntoView(host);
        Tabs.SelectedItem = DetailTab;
    }

    private void ShowDetail(Host? host)
    {
        DetailPanel.DataContext = host;
        NoSelectionText.Visibility = host == null ? Visibility.Visible : Visibility.Collapsed;
        DetailContent.Visibility = host == null ? Visibility.Collapsed : Visibility.Visible;

        // Toutes les CVE de la machine dans un seul tableau, avec le logiciel concerné.
        var rows = host?.Services
            .SelectMany(s => s.Vulnerabilities.Select(v => new CveRow(
                v.CveId, v.CvssScore, v.Severity, v.KnownExploited,
                $"{s.Product} {s.Version} (port {s.Port})", v.Description, new Uri(v.Url))))
            .OrderByDescending(v => v.KnownExploited)
            .ThenByDescending(v => v.CvssScore ?? 0)
            .ToList() ?? new List<CveRow>();
        CveGrid.ItemsSource = rows;
        CveGrid.Visibility = rows.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        NoCveText.Visibility = host != null && rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void SetBusy(bool busy)
    {
        ScanButton.IsEnabled = !busy;
        CancelButton.IsEnabled = busy;
        DemoMode.IsEnabled = !busy;
        TargetBox.IsEnabled = !busy;
        BusyBar.Value = 0;
        BusyBar.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        Cursor = busy ? Cursors.AppStarting : null;
    }

    /// <summary>Rappelle en permanence où l'IA rédige les synthèses (et si les données sortent de l'ordinateur).</summary>
    private void UpdateAiBadge()
    {
        var ai = _settings.Ai;
        string text, tip;
        Color color;
        if (DemoMode.IsChecked == true)
        {
            (text, tip, color) = ("Mode démo : synthèses d'exemple", "Les synthèses de l'exemple sont écrites à la main.", Color.FromRgb(0xEC, 0xEF, 0xF1));
        }
        else
        {
            (text, tip, color) = ai.Mode switch
            {
                AiMode.Local => ($"IA locale · {ai.LocalModel}", $"Modèle local ({ai.LocalEndpoint}) : l'inventaire ne quitte pas l'ordinateur.", Color.FromRgb(0xE8, 0xF5, 0xE9)),
                AiMode.Api => ($"IA en ligne · {ai.ApiModel} — données envoyées", $"API externe ({ai.ApiEndpoint}) : l'inventaire du réseau est envoyé à ce service.", Color.FromRgb(0xFF, 0xE0, 0xB2)),
                AiMode.LocalThenApi => ($"IA locale, sinon en ligne · {ai.ApiModel}", $"Modèle local en priorité ; s'il ne répond pas, l'inventaire est envoyé à {ai.ApiEndpoint}.", Color.FromRgb(0xFF, 0xF3, 0xE0)),
                _ => ("IA désactivée : synthèse automatique", "Les synthèses sont rédigées par des règles, sans IA. Rien ne quitte l'ordinateur.", Color.FromRgb(0xEC, 0xEF, 0xF1)),
            };
        }
        AiBadgeText.Text = text;
        AiBadge.ToolTip = tip + "\nRéglage : Paramètres…";
        AiBadge.Background = new SolidColorBrush(color);
    }

    // --- Réseaux proposés ----------------------------------------------------------------------------

    public record NetworkChoice(string Cidr, string Description)
    {
        public override string ToString() => Cidr;
    }

    /// <summary>Propose les réseaux de cet ordinateur (cartes actives), et le dernier réseau scanné.</summary>
    private void FillNetworks()
    {
        var choices = new List<NetworkChoice>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                foreach (var address in nic.GetIPProperties().UnicastAddresses)
                {
                    if (address.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                    var prefix = address.PrefixLength;
                    var bytes = address.Address.GetAddressBytes();
                    if (bytes[0] == 169 && bytes[1] == 254) continue; // adresse automatique, sans réseau réel
                    if (prefix < ScanTarget.MinPrefix || prefix > 30) continue;
                    var cidr = ScanTarget.NetworkOf(address.Address, prefix);
                    if (choices.All(c => c.Cidr != cidr))
                        choices.Add(new NetworkChoice(cidr, nic.Name));
                }
            }
        }
        catch (NetworkInformationException) { /* pas de liste : saisie libre */ }

        if (!string.IsNullOrWhiteSpace(_settings.LastTarget) && choices.All(c => c.Cidr != _settings.LastTarget))
            choices.Insert(0, new NetworkChoice(_settings.LastTarget, "dernier scan"));

        TargetBox.ItemsSource = choices;
        TargetBox.Text = _settings.LastTarget
                         ?? choices.FirstOrDefault(c => c.Cidr.StartsWith("192.168.56."))?.Cidr
                         ?? choices.FirstOrDefault()?.Cidr
                         ?? "192.168.56.0/24";
    }

    // --- Divers ------------------------------------------------------------------------------------

    private void Link_RequestNavigate(object sender, RequestNavigateEventArgs e)
    {
        Process.Start(new ProcessStartInfo(e.Uri.AbsoluteUri) { UseShellExecute = true });
        e.Handled = true;
    }

    /// <summary>Le tableau des services est dans une zone qui défile : on lui laisse passer la molette.</summary>
    private void InnerGrid_PreviewMouseWheel(object sender, MouseWheelEventArgs e)
    {
        if (e.Handled || sender is not FrameworkElement { Parent: UIElement parent }) return;
        e.Handled = true;
        parent.RaiseEvent(new MouseWheelEventArgs(e.MouseDevice, e.Timestamp, e.Delta) { RoutedEvent = MouseWheelEvent, Source = sender });
    }

    /// <summary>Cherche un dossier du dépôt (ex. fixtures) en remontant depuis l'exécutable.</summary>
    private static string? FindFolder(string name)
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        {
            var candidate = Path.Combine(dir.FullName, name);
            if (Directory.Exists(candidate)) return candidate;
        }
        return null;
    }
}
