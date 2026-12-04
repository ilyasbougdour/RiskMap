using System.Net;
using System.Text;
using RiskMap.Analysis;
using RiskMap.Analysis.Scoring;
using RiskMap.Core.Fakes;
using RiskMap.Core.Models;
using RiskMap.Core.Pipeline;
using RiskMap.Core.Reports;
using RiskMap.Core.Settings;
using RiskMap.Core.Storage;
using RiskMap.Scanner;

// Outil en ligne de commande : chaque étape peut être lancée seule (pour tester un module), ou tout le pipeline.
// Toutes les commandes produisent un ScanResult en JSON (à l'écran, ou dans un fichier avec --out),
// et --html écrit en plus le rapport HTML. Les paramètres sont ceux de l'application (%APPDATA%\RiskMap\settings.json).

Console.OutputEncoding = Encoding.UTF8;

if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
{
    PrintHelp();
    return 0;
}

Options options;
try
{
    options = Options.Parse(args.Skip(1).ToArray());
}
catch (ArgumentException ex)
{
    Console.Error.WriteLine($"Erreur : {ex.Message}");
    return 1;
}

var settings = RiskMapSettings.Load();
if (options.Ai is AiMode mode) settings.Ai.Mode = mode;
if (options.AiUrl != null) settings.Ai.ApiEndpoint = options.AiUrl;
if (options.AiModel != null) settings.Ai.ApiModel = options.AiModel;
if (options.Offline) settings.Nvd.Offline = true;

var progress = new ConsoleProgress();
using var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };

try
{
    ScanResult result;
    switch (args[0])
    {
        case "fixtures":
            WriteFixtures(options.Positional ?? "fixtures");
            return 0;

        case "report": // JSON → rapport HTML
        {
            var input = options.Positional ?? throw new ArgumentException("Indiquez un résultat JSON, ex. fixtures/3-analyzed.json");
            result = JsonStore.Load<ScanResult>(input);
            var output = options.Out ?? options.Html ?? Path.ChangeExtension(input, ".html");
            WriteReport(output, result);
            return 0;
        }

        case "discover": // Découverte (Aida)
        {
            var target = options.Positional ?? throw new ArgumentException("Indiquez un réseau, ex. 192.168.56.0/24");
            WarnRealScan(target);
            result = new ScanResult { Target = target, StartedAt = DateTime.Now };
            result.Hosts = await Stages.Discovery(settings).DiscoverAsync(target, progress, cts.Token);
            break;
        }

        case "scan": // Scanner (Ilyass) : une adresse IP, ou un fichier JSON de machines
        {
            result = LoadOrSingleHost(options.Positional ?? Path.Combine("fixtures", "1-discovered.json"));
            WarnRealScan(result.Target);
            var scanner = Stages.Scanner(settings);
            var os = new OsDetector();
            foreach (var host in result.Hosts)
            {
                Console.Error.WriteLine($"  Scan de {host.IpAddress}...");
                await scanner.ScanAsync(host, cts.Token);
                os.Detect(host);
            }
            break;
        }

        case "analyze": // Analyse & IA : part d'un fichier de machines déjà scannées
        {
            result = JsonStore.Load<ScanResult>(options.Positional ?? Path.Combine("fixtures", "2-scanned.json"));
            var analyzer = HostAnalyzer.Create(settings, progress);
            Console.Error.WriteLine($"  Synthèse : {analyzer.SummaryProvider?.Name ?? "automatique (IA désactivée)"}");
            foreach (var host in result.Hosts)
            {
                Console.Error.WriteLine($"  Analyse de {host.IpAddress}...");
                await analyzer.AnalyzeAsync(host, cts.Token);
            }
            await analyzer.AnalyzeNetworkAsync(result, cts.Token);
            break;
        }

        case "run": // Tout le pipeline : vrais modules par défaut, --demo pour les données d'exemple
        {
            var target = options.Positional ?? (options.Demo ? FakeData.Target : throw new ArgumentException("Indiquez un réseau, ex. 192.168.56.0/24 (ou --demo)"));
            bool real(string module) => !options.Demo && (options.Real.Count == 0 || options.Real.Contains(module) || options.Real.Contains("all"));
            var (d, s, a) = (real("discovery"), real("scanner"), real("analysis"));
            Console.Error.WriteLine($"  Modules réels : {(d || s || a ? string.Join(", ", new[] { d ? "découverte" : null, s ? "scanner" : null, a ? "analyse" : null }.OfType<string>()) : "aucun (démo)")}");
            if (d || s) WarnRealScan(target);
            if (a) Console.Error.WriteLine($"  Synthèse : {DescribeAi(settings)}");
            var stages = Stages.Create(d, s, a, settings, progress);
            result = await new ScanPipeline(stages).RunAsync(target, progress, cts.Token);
            break;
        }

        default:
            Console.Error.WriteLine($"Commande inconnue : {args[0]}");
            PrintHelp();
            return 1;
    }

    result.FinishedAt ??= DateTime.Now;
    if (options.Out != null)
    {
        JsonStore.Save(options.Out, result);
        Console.Error.WriteLine($"  Résultat enregistré dans {options.Out}");
    }
    if (options.Html != null)
        WriteReport(options.Html, result);
    if (options.Out == null && options.Html == null)
        Console.WriteLine(JsonStore.Serialize(result));
    return 0;
}
catch (OperationCanceledException)
{
    Console.Error.WriteLine("Arrêté.");
    return 130;
}
catch (Exception ex) when (ex is ArgumentException or FileNotFoundException or DirectoryNotFoundException or InvalidDataException or System.Text.Json.JsonException)
{
    Console.Error.WriteLine($"Erreur : {ex.Message}");
    return 1;
}

static ScanResult LoadOrSingleHost(string input)
{
    if (IPAddress.TryParse(input, out _))
        return new ScanResult { Target = input, StartedAt = DateTime.Now, Hosts = { new Host { IpAddress = input } } };
    return JsonStore.Load<ScanResult>(input);
}

static void WarnRealScan(string target) =>
    Console.Error.WriteLine($"  Scan réel de {target} : ne scannez que des réseaux qui vous appartiennent ou pour lesquels vous avez une autorisation.");

static string DescribeAi(RiskMapSettings settings)
{
    var provider = RiskMap.Analysis.Ai.SummaryProviderFactory.Create(settings.Ai, settings.AiApiKey);
    if (provider == null) return "automatique (IA désactivée)";
    return provider.SendsDataOutside
        ? $"{provider.Name} — ATTENTION : l'inventaire du réseau est envoyé à ce service"
        : provider.Name;
}

static void WriteReport(string path, ScanResult result)
{
    var html = HtmlReport.Generate(result, RiskRules.LoadOrDefault().Describe());
    var dir = Path.GetDirectoryName(Path.GetFullPath(path));
    if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
    File.WriteAllText(path, html, new UTF8Encoding(false));
    Console.Error.WriteLine($"  Rapport HTML écrit dans {path}");
}

static void WriteFixtures(string dir)
{
    var analyzed = FakeData.Analyzed();
    var discovered = new ScanResult { Target = analyzed.Target, StartedAt = analyzed.StartedAt, FinishedAt = analyzed.FinishedAt, Hosts = FakeData.Discovered() };
    var scanned = new ScanResult { Target = analyzed.Target, StartedAt = analyzed.StartedAt, FinishedAt = analyzed.FinishedAt, Hosts = FakeData.Scanned() };

    JsonStore.Save(Path.Combine(dir, "1-discovered.json"), discovered);
    JsonStore.Save(Path.Combine(dir, "2-scanned.json"), scanned);
    JsonStore.Save(Path.Combine(dir, "3-analyzed.json"), analyzed);
    Console.Error.WriteLine($"  Données d'exemple écrites dans {Path.GetFullPath(dir)}");
}

static void PrintHelp() => Console.WriteLine($"""
    RiskMap — outil en ligne de commande

      run <réseau> [options]       Pipeline complet : découverte, scan, analyse, synthèse
      discover <réseau>            Découverte seule (ex. 192.168.56.0/24)
      scan [ip | fichier.json]     Scanner seul. Par défaut : fixtures/1-discovered.json
      analyze [fichier.json]       Analyse seule (versions, CVE, score, synthèse). Par défaut : fixtures/2-scanned.json
      report <fichier.json>        Rapport HTML à partir d'un résultat enregistré
      fixtures [dossier]           Régénère les données d'exemple (par défaut : fixtures/)

    Options :
      --out fichier.json           Enregistre le résultat au lieu de l'afficher
      --html rapport.html          Écrit aussi le rapport HTML
      --ai none|local|api|local-then-api
                                   Choix de l'IA pour cette commande (sinon : paramètres de l'application)
      --ai-url adresse             Adresse de l'IA en ligne (ex. https://generativelanguage.googleapis.com/v1beta/openai)
      --ai-model modèle            Modèle de l'IA en ligne (ex. gemini-2.5-flash, gpt-4o-mini)
      --offline                    CVE : seulement le cache local, sans interroger la NVD
      --demo                       (run) Données d'exemple, sans rien envoyer sur le réseau
      --real discovery,scanner,analysis
                                   (run) Seulement ces modules en vrai, les autres en démo (pour tester un module)

    Paramètres partagés avec l'application : {RiskMapSettings.DefaultPath}
    Clés : variables d'environnement RISKMAP_API_KEY (IA en ligne) et NVD_API_KEY (NVD), ou écran Paramètres de l'application.

    Exemples :
      dotnet run --project src/RiskMap.Cli -- run 192.168.56.0/24 --out resultat.json --html rapport.html
      dotnet run --project src/RiskMap.Cli -- run --demo --html demo.html
      dotnet run --project src/RiskMap.Cli -- analyze fixtures/2-scanned.json --ai none --out analyse.json
    """);

/// <summary>Affiche la progression immédiatement, dans l'ordre (Progress<T> l'afficherait en différé).</summary>
class ConsoleProgress : IProgress<string>
{
    public void Report(string value) => Console.Error.WriteLine($"  {value}");
}

class Options
{
    public string? Positional { get; private set; }
    public string? Out { get; private set; }
    public string? Html { get; private set; }
    public AiMode? Ai { get; private set; }
    public string? AiUrl { get; private set; }
    public string? AiModel { get; private set; }
    public bool Offline { get; private set; }
    public bool Demo { get; private set; }
    public HashSet<string> Real { get; } = new(StringComparer.OrdinalIgnoreCase);

    public static Options Parse(string[] args)
    {
        var o = new Options();
        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--out" when i + 1 < args.Length:
                    o.Out = args[++i];
                    break;
                case "--html" when i + 1 < args.Length:
                    o.Html = args[++i];
                    break;
                case "--ai" when i + 1 < args.Length:
                    o.Ai = args[++i].ToLowerInvariant() switch
                    {
                        "none" or "off" or "aucune" => AiMode.Disabled,
                        "local" => AiMode.Local,
                        "api" => AiMode.Api,
                        "local-then-api" or "auto" => AiMode.LocalThenApi,
                        var other => throw new ArgumentException($"--ai {other} : choisir none, local, api ou local-then-api"),
                    };
                    break;
                case "--ai-url" when i + 1 < args.Length:
                    o.AiUrl = args[++i];
                    break;
                case "--ai-model" when i + 1 < args.Length:
                    o.AiModel = args[++i];
                    break;
                case "--offline":
                    o.Offline = true;
                    break;
                case "--demo":
                    o.Demo = true;
                    break;
                case "--real" when i + 1 < args.Length:
                    foreach (var s in args[++i].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                        o.Real.Add(s);
                    break;
                default:
                    if (args[i].StartsWith("--")) throw new ArgumentException($"Option inconnue ou incomplète : {args[i]}");
                    o.Positional ??= args[i];
                    break;
            }
        }
        return o;
    }
}
