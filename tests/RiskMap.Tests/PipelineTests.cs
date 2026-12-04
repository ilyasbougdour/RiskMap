using RiskMap.Analysis;
using RiskMap.Analysis.Ai;
using RiskMap.Analysis.Cve;
using RiskMap.Analysis.Scoring;
using RiskMap.Core.Fakes;
using RiskMap.Core.Models;
using RiskMap.Core.Pipeline;
using RiskMap.Core.Reports;
using RiskMap.Core.Settings;
using RiskMap.Core.Storage;

namespace RiskMap.Tests;

/// <summary>Source de CVE de test : répond sans réseau, compte les appels, peut tomber en panne.</summary>
internal sealed class FakeSource : IVulnerabilitySource
{
    public int Calls;
    public bool Fail;

    public Task<List<Vulnerability>> FindAsync(string cpe, CancellationToken ct)
    {
        Calls++;
        if (Fail) throw new CveLookupException("NVD injoignable (test)");
        var list = cpe.Contains(":vsftpd_project:vsftpd:2.3.4:")
            ? new List<Vulnerability> { new() { CveId = "CVE-2011-2523", CvssScore = 9.8, Severity = "CRITICAL", Description = "Porte dérobée." } }
            : new List<Vulnerability>();
        return Task.FromResult(list);
    }
}

/// <summary>IA de test : renvoie un texte fixe (avec une CVE inventée), ou tombe en panne.</summary>
internal sealed class FakeAi : ISummaryProvider
{
    public bool Fail;
    public string Name => "IA de test";
    public bool SendsDataOutside { get; init; }

    public Task<AiText> SummarizeAsync(Host host, CancellationToken ct) => Answer(PromptBuilder.ForHost(host));

    public Task<AiText> SummarizeNetworkAsync(ScanResult result, CancellationToken ct) =>
        Answer(PromptBuilder.ForNetwork(result, new RiskScorer(RiskRules.Default())));

    private Task<AiText> Answer(Prompt prompt)
    {
        if (Fail) throw new AiUnavailableException("serveur arrêté (test)");
        var text = SummaryGuard.Clean("Machine potentiellement vulnérable : CVE-2011-2523, et CVE-2031-12345 inventée.", prompt.AllowedCves).Text;
        return Task.FromResult(new AiText(text, Name, SendsDataOutside));
    }
}

public class HostAnalyzerTests
{
    private static Host Metasploitable() => FakeData.Scanned().Single(h => h.IpAddress == "192.168.56.101");

    private static HostAnalyzer Analyzer(IVulnerabilitySource source, ISummaryProvider? ai) =>
        new(new BannerParser(), source, new RiskScorer(RiskRules.LoadOrDefault()), ai);

    [Fact]
    public async Task Full_analysis_of_a_scanned_host()
    {
        var host = Metasploitable();
        await Analyzer(new FakeSource(), new FakeAi()).AnalyzeAsync(host, CancellationToken.None);

        var ftp = host.Services.Single(s => s.Port == 21);
        Assert.Equal(("vsftpd", "2.3.4", InfoState.Identified, CveLookupState.Done), (ftp.Product, ftp.Version, ftp.VersionState, ftp.CveLookup));
        Assert.Equal("CVE-2011-2523", ftp.Vulnerabilities.Single().CveId);
        Assert.Equal(2, ftp.Cpes.Count); // vsftpd_project et beasts

        var telnet = host.Services.Single(s => s.Port == 23);
        Assert.Equal(CveLookupState.NotSearched, telnet.CveLookup);

        Assert.NotNull(host.Risk);
        Assert.Equal(RiskLevel.Critical, host.Risk!.Level);
        Assert.Contains("CVE-2011-2523", host.AiSummary);
        Assert.DoesNotContain("CVE-2031-12345", host.AiSummary); // l'IA n'a pas le droit d'inventer
        Assert.Equal("IA de test", host.AiSummarySource);
    }

    [Fact]
    public async Task Nvd_failure_is_reported_not_hidden()
    {
        var host = Metasploitable();
        await Analyzer(new FakeSource { Fail = true }, null).AnalyzeAsync(host, CancellationToken.None);
        var ftp = host.Services.Single(s => s.Port == 21);
        Assert.Equal(CveLookupState.Failed, ftp.CveLookup);
        Assert.Contains(host.Risk!.Factors, f => f.Source == "unknown" && f.Reason.Contains("recherche de CVE impossible"));
    }

    [Fact]
    public async Task Unavailable_ai_falls_back_to_the_automatic_summary()
    {
        var host = Metasploitable();
        await Analyzer(new FakeSource(), new FakeAi { Fail = true }).AnalyzeAsync(host, CancellationToken.None);
        Assert.StartsWith(RuleBasedSummaryProvider.SourceName, host.AiSummarySource);
        Assert.Contains("IA indisponible", host.AiSummarySource);
        Assert.Contains("Correctifs prioritaires", host.AiSummary);
        Assert.Contains("potentiellement", host.AiSummary);
    }

    [Fact]
    public async Task External_ai_is_flagged_on_the_result()
    {
        var result = new ScanResult { Target = "192.168.56.0/24", Hosts = { Metasploitable() } };
        var analyzer = Analyzer(new FakeSource(), new FakeAi { SendsDataOutside = true });
        await analyzer.AnalyzeAsync(result.Hosts[0], CancellationToken.None);
        await analyzer.AnalyzeNetworkAsync(result, CancellationToken.None);
        Assert.True(result.AiDataSentOutside);
        Assert.Contains("hors de l'ordinateur", result.Hosts[0].AiSummarySource);
        Assert.NotNull(result.AiSummary);
    }

    [Fact]
    public async Task Host_without_open_port_gets_a_plain_sentence()
    {
        var host = new Host { IpAddress = "10.0.0.9", Ttl = 64 };
        await Analyzer(new FakeSource(), new FakeAi()).AnalyzeAsync(host, CancellationToken.None);
        Assert.Equal(0, host.Risk!.Score);
        Assert.Contains("Aucun des ports testés", host.AiSummary);
    }

    [Fact]
    public async Task Fallback_provider_uses_the_api_when_the_local_model_is_down()
    {
        var provider = new FallbackSummaryProvider(new FakeAi { Fail = true }, new FakeAi { SendsDataOutside = true });
        Assert.True(provider.SendsDataOutside); // on prévient avant, au cas où le secours serve
        var answer = await provider.SummarizeAsync(Metasploitable(), CancellationToken.None);
        Assert.True(answer.SentOutside);
        Assert.Contains("l'IA locale n'a pas répondu", answer.Source);
    }
}

public class RuleBasedSummaryTests
{
    [Fact]
    public void Network_priorities_cover_each_risky_host_first()
    {
        var summary = new RuleBasedSummaryProvider(RiskRules.LoadOrDefault()).ForNetwork(FakeData.Analyzed());
        Assert.Contains("Priorités pour le réseau", summary);
        Assert.Contains("192.168.56.101", summary);
        Assert.Contains("192.168.56.1 ", summary);
        Assert.Contains("CVE-2011-2523", summary);
    }

    [Fact]
    public void Prompt_only_allows_the_transmitted_cves()
    {
        var host = FakeData.Analyzed().Hosts.Single(h => h.IpAddress == "192.168.56.101");
        var prompt = PromptBuilder.ForHost(host);
        Assert.Contains("CVE-2011-2523", prompt.AllowedCves);
        Assert.Contains("CVE-2011-2523", prompt.User);
        Assert.Contains("masquée", prompt.System);
        Assert.Contains("potentiellement vulnérable", prompt.System);
    }
}

public class CveCacheTests
{
    private static string TempDir() => Directory.CreateTempSubdirectory("riskmap-test-").FullName;

    private const string Cpe = "cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*";

    [Fact]
    public async Task Second_lookup_comes_from_the_cache()
    {
        var source = new FakeSource();
        var cache = new CveCache(source, TempDir());
        await cache.FindAsync(Cpe, CancellationToken.None);
        var again = await cache.FindAsync(Cpe, CancellationToken.None);
        Assert.Equal(1, source.Calls);
        Assert.Equal("CVE-2011-2523", again.Single().CveId);
    }

    [Fact]
    public async Task Expired_cache_is_still_used_when_the_nvd_is_down()
    {
        var dir = TempDir();
        await new CveCache(new FakeSource(), dir).FindAsync(Cpe, CancellationToken.None);
        var down = new FakeSource { Fail = true };
        var result = await new CveCache(down, dir, TimeSpan.Zero).FindAsync(Cpe, CancellationToken.None);
        Assert.Equal(1, down.Calls);
        Assert.Single(result);
    }

    [Fact]
    public async Task Offline_without_cache_is_an_error_not_an_empty_list()
    {
        await Assert.ThrowsAsync<CveLookupException>(() => new CveCache(null, TempDir()).FindAsync(Cpe, CancellationToken.None));
    }

    [Fact]
    public void Cache_file_names_are_readable() =>
        Assert.EndsWith("openbsd_openssh_8.9_p1.json", new CveCache(null, "x").PathFor("cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*"));
}

public class PipelineAndReportTests
{
    [Fact]
    public async Task Demo_pipeline_runs_end_to_end()
    {
        var stages = new PipelineStages(new FakeHostDiscovery(), new FakePortScanner(), new FakeOsDetector(), new FakeHostAnalyzer());
        var percents = new List<double>();
        var result = await new ScanPipeline(stages) { Percent = new SyncProgress<double>(percents.Add) }.RunAsync(FakeData.Target);
        Assert.Equal(4, result.Hosts.Count);
        Assert.All(result.Hosts, h => Assert.NotNull(h.Risk));
        Assert.NotNull(result.AiSummary);
        Assert.Equal(100, percents[^1]);
    }

    [Fact]
    public async Task A_failing_host_does_not_stop_the_scan()
    {
        var stages = new PipelineStages(new FakeHostDiscovery(), new ThrowingScanner("192.168.56.102"), new FakeOsDetector(), new FakeHostAnalyzer());
        var messages = new List<string>();
        var result = await new ScanPipeline(stages).RunAsync(FakeData.Target, new SyncProgress<string>(messages.Add));
        Assert.Equal(4, result.Hosts.Count);
        Assert.Contains(messages, m => m.Contains("192.168.56.102") && m.Contains("erreur"));
    }

    [Fact]
    public void Sample_data_is_consistent_with_the_real_scorer()
    {
        var scorer = new RiskScorer(RiskRules.LoadOrDefault());
        foreach (var host in FakeData.Analyzed().Hosts)
        {
            var real = scorer.Score(host);
            Assert.Equal(real.Score, host.Risk!.Score);
            Assert.Equal(real.Level, host.Risk.Level);
        }
    }

    [Fact]
    public void Html_report_contains_the_essentials_and_escapes_text()
    {
        var result = FakeData.Analyzed();
        result.Hosts[0].Hostname = "<script>alert(1)</script>";
        result.AiDataSentOutside = true;
        var html = HtmlReport.Generate(result, RiskRules.LoadOrDefault().Describe());
        Assert.Contains("192.168.56.0/24", html);
        Assert.Contains("https://nvd.nist.gov/vuln/detail/CVE-2011-2523", html);
        Assert.Contains("Synthèse du réseau", html);
        Assert.Contains("<svg", html);
        Assert.Contains("envoyé à ce service", html);
        Assert.Contains("Telnet 23 : +30", html);
        Assert.DoesNotContain("<script>alert(1)</script>", html);
        Assert.Contains("&lt;script&gt;", html);
    }

    [Fact]
    public void Old_result_files_without_the_new_fields_still_open()
    {
        var json = """{ "target": "10.0.0.0/24", "hosts": [ { "ipAddress": "10.0.0.1", "services": [ { "port": 22, "versionState": "Identified" } ] } ] }""";
        var result = JsonStore.Load<ScanResult>(WriteTemp(json));
        Assert.Equal(CveLookupState.NotSearched, result.Hosts[0].Services[0].CveLookup);
        Assert.False(result.AiDataSentOutside);
    }

    private static string WriteTemp(string content)
    {
        var path = Path.GetTempFileName();
        File.WriteAllText(path, content);
        return path;
    }

    private sealed class ThrowingScanner : RiskMap.Core.Contracts.IPortScanner
    {
        private readonly string _ip;
        public ThrowingScanner(string ip) => _ip = ip;
        public Task ScanAsync(Host host, CancellationToken ct) =>
            host.IpAddress == _ip ? throw new InvalidOperationException("panne simulée") : new FakePortScanner().ScanAsync(host, ct);
    }
}

/// <summary>IProgress qui appelle tout de suite (Progress&lt;T&gt; passerait par le contexte de synchronisation).</summary>
internal sealed class SyncProgress<T> : IProgress<T>
{
    private readonly Action<T> _action;
    public SyncProgress(Action<T> action) => _action = action;
    public void Report(T value) { lock (this) _action(value); }
}

public class SettingsTests
{
    [Fact]
    public void Missing_or_broken_file_gives_defaults()
    {
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".json");
        Assert.Equal(AiMode.Local, RiskMapSettings.Load(path).Ai.Mode);
        File.WriteAllText(path, "{ pas du json");
        Assert.Equal(25000, RiskMapSettings.Load(path).Scan.BannerTimeoutMs);
    }

    [Fact]
    public void Keys_are_never_stored_in_clear()
    {
        if (!OperatingSystem.IsWindows()) return;
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".json");
        var settings = new RiskMapSettings { Ai = { Mode = AiMode.Api } };
        settings.Ai.ApiKeyProtected = SecretProtector.Protect("sk-test-1234567890");
        settings.Save(path);
        var text = File.ReadAllText(path);
        Assert.DoesNotContain("sk-test-1234567890", text);
        Assert.Equal("sk-test-1234567890", SecretProtector.Unprotect(RiskMapSettings.Load(path).Ai.ApiKeyProtected));
    }
}
