using RiskMap.Analysis.Ai;
using RiskMap.Analysis.Cve;
using RiskMap.Analysis.Scoring;
using RiskMap.Core.Contracts;
using RiskMap.Core.Models;
using RiskMap.Core.Settings;

namespace RiskMap.Analysis;

/// <summary>
/// Module Analyse & IA : point d'entrée appelé par le pipeline pour chaque machine.
/// Enchaîne : bannière → produit/version → CVE (NVD + cache) → score → synthèse IA.
/// Puis, une fois toutes les machines analysées, une synthèse globale du réseau.
/// </summary>
public class HostAnalyzer : IHostAnalyzer, INetworkAnalyzer
{
    private readonly BannerParser _parser;
    private readonly IVulnerabilitySource _vulnerabilities;
    private readonly RiskScorer _scorer;
    private readonly ISummaryProvider? _summary;
    private readonly RuleBasedSummaryProvider _ruleBased;
    private readonly bool _networkSummary;

    private bool _sentOutside;
    private string? _aiError;

    public HostAnalyzer(BannerParser parser, IVulnerabilitySource vulnerabilities, RiskScorer scorer,
                        ISummaryProvider? summary, bool networkSummary = true)
    {
        _parser = parser;
        _vulnerabilities = vulnerabilities;
        _scorer = scorer;
        _summary = summary;
        _networkSummary = networkSummary;
        _ruleBased = new RuleBasedSummaryProvider(scorer.Rules);
    }

    /// <summary>Messages d'avancement détaillés (requêtes NVD, synthèse IA...).</summary>
    public IProgress<string>? Progress { get; set; }

    /// <summary>L'IA utilisée, ou null si elle est désactivée.</summary>
    public ISummaryProvider? SummaryProvider => _summary;

    /// <summary>Configuration par défaut : paramètres enregistrés par l'application (ou valeurs par défaut).</summary>
    public static HostAnalyzer CreateDefault() => Create(RiskMapSettings.Load());

    /// <summary>NVD avec cache local, règles du fichier rules/port-rules.json, IA choisie dans les paramètres.</summary>
    public static HostAnalyzer Create(RiskMapSettings settings, IProgress<string>? progress = null, string? cacheFolder = null)
    {
        var rules = RiskRules.LoadOrDefault();
        var nvd = settings.Nvd.Offline ? null : new NvdClient { ApiKey = settings.NvdApiKey, Progress = progress };
        var cache = new CveCache(nvd, cacheFolder ?? RiskMapSettings.NvdCacheFolder, TimeSpan.FromDays(Math.Max(1, settings.Nvd.CacheDays)));
        var summary = SummaryProviderFactory.Create(settings.Ai, settings.AiApiKey, rules);
        return new HostAnalyzer(new BannerParser(), cache, new RiskScorer(rules), summary, settings.Ai.NetworkSummary)
        {
            Progress = progress,
        };
    }

    public async Task AnalyzeAsync(Host host, CancellationToken ct)
    {
        foreach (var service in host.Services)
        {
            _parser.Identify(service);
            service.Vulnerabilities = new();
            service.Cpes = new();
            service.CveLookup = CveLookupState.NotSearched;

            if (service.VersionState != InfoState.Identified || service.Version == null) continue;

            var cpes = ProductCatalog.CpesFor(service.Product, service.Version);
            if (cpes.Count == 0)
            {
                service.CveLookup = CveLookupState.NotListed;
                continue;
            }
            service.Cpes = cpes;
            await LookupAsync(host, service, ct);
        }

        host.Risk = _scorer.Score(host);
        await SummarizeHostAsync(host, ct);
    }

    /// <summary>Interroge chaque CPE du logiciel et fusionne les CVE (sans doublon).</summary>
    private async Task LookupAsync(Host host, Service service, CancellationToken ct)
    {
        var found = new Dictionary<string, Vulnerability>(StringComparer.OrdinalIgnoreCase);
        var failures = new List<string>();
        foreach (var cpe in service.Cpes)
        {
            Progress?.Report($"{host.IpAddress} : recherche des CVE de {service.Product} {service.Version}...");
            try
            {
                foreach (var v in await _vulnerabilities.FindAsync(cpe, ct))
                    found.TryAdd(v.CveId, v);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                failures.Add(ex.Message);
            }
        }

        if (failures.Count == service.Cpes.Count)
        {
            service.CveLookup = CveLookupState.Failed;
            Progress?.Report($"{host.IpAddress} : CVE de {service.Product} {service.Version} introuvables ({failures[0]}).");
            return;
        }

        service.CveLookup = CveLookupState.Done;
        service.Vulnerabilities = found.Values
            .OrderByDescending(v => v.CvssScore ?? 0)
            .ThenByDescending(v => v.KnownExploited)
            .ThenBy(v => v.CveId, StringComparer.Ordinal)
            .ToList();
    }

    private async Task SummarizeHostAsync(Host host, CancellationToken ct)
    {
        if (host.Services.Count == 0)
        {
            host.AiSummary = RuleBasedSummaryProvider.NoServices(host);
            host.AiSummarySource = RuleBasedSummaryProvider.SourceName;
            return;
        }

        if (_summary != null)
        {
            try
            {
                Progress?.Report($"{host.IpAddress} : rédaction de la synthèse ({_summary.Name})...");
                var answer = await _summary.SummarizeAsync(host, ct);
                Apply(answer, text => host.AiSummary = text, source => host.AiSummarySource = source);
                return;
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                _aiError = ex.Message;
                Progress?.Report($"{host.IpAddress} : IA indisponible ({ex.Message}), synthèse automatique à la place.");
            }
        }

        var fallback = _ruleBased.ForHost(host);
        host.AiSummary = fallback;
        host.AiSummarySource = FallbackSource();
    }

    public async Task AnalyzeNetworkAsync(ScanResult result, CancellationToken ct)
    {
        if (_networkSummary)
        {
            var done = false;
            if (_summary != null)
            {
                try
                {
                    Progress?.Report($"Rédaction de la synthèse du réseau ({_summary.Name})...");
                    var answer = await _summary.SummarizeNetworkAsync(result, ct);
                    Apply(answer, text => result.AiSummary = text, source => result.AiSummarySource = source);
                    done = true;
                }
                catch (Exception ex) when (!ct.IsCancellationRequested)
                {
                    _aiError = ex.Message;
                }
            }
            if (!done)
            {
                result.AiSummary = _ruleBased.ForNetwork(result);
                result.AiSummarySource = FallbackSource();
            }
        }
        result.AiDataSentOutside = _sentOutside || result.Hosts.Any(h => SentOutsideMarker(h.AiSummarySource));
    }

    private void Apply(AiText answer, Action<string> setText, Action<string> setSource)
    {
        setText(answer.Text);
        setSource(answer.SentOutside ? answer.Source + " — données envoyées hors de l'ordinateur" : answer.Source);
        _sentOutside |= answer.SentOutside;
    }

    private static bool SentOutsideMarker(string? source) =>
        source?.Contains("données envoyées hors de l'ordinateur", StringComparison.Ordinal) == true;

    private string FallbackSource() => _summary == null
        ? RuleBasedSummaryProvider.SourceName + " — IA désactivée dans les paramètres"
        : RuleBasedSummaryProvider.SourceName + $" — IA indisponible : {_aiError}";
}
