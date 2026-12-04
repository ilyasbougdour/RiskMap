using RiskMap.Analysis;
using RiskMap.Core.Contracts;
using RiskMap.Core.Fakes;
using RiskMap.Core.Pipeline;
using RiskMap.Core.Settings;
using RiskMap.Discovery;
using RiskMap.Scanner;

/// <summary>Choisit, pour chaque étape, la vraie implémentation (réglée par les paramètres) ou la fausse (données d'exemple).</summary>
static class Stages
{
    public static PipelineStages Create(bool realDiscovery, bool realScanner, bool realAnalysis,
                                        RiskMapSettings settings, IProgress<string>? progress) => new(
        realDiscovery ? Discovery(settings) : new FakeHostDiscovery(),
        realScanner ? Scanner(settings) : new FakePortScanner(),
        realScanner ? new OsDetector() : new FakeOsDetector(),
        realAnalysis ? HostAnalyzer.Create(settings, progress) : new FakeHostAnalyzer());

    public static IHostDiscovery Discovery(RiskMapSettings settings) =>
        new PingSweepDiscovery { TimeoutMs = settings.Scan.PingTimeoutMs, ArpFallback = settings.Scan.ArpFallback };

    public static TcpPortScanner Scanner(RiskMapSettings settings)
    {
        var scanner = new TcpPortScanner
        {
            ConnectTimeoutMs = settings.Scan.ConnectTimeoutMs,
            BannerTimeoutMs = settings.Scan.BannerTimeoutMs,
        };
        scanner.AddPorts(settings.Scan.ExtraPorts);
        return scanner;
    }
}
