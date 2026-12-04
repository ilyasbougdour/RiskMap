using RiskMap.Analysis;
using RiskMap.Core.Fakes;
using RiskMap.Core.Pipeline;
using RiskMap.Core.Settings;
using RiskMap.Discovery;
using RiskMap.Scanner;

namespace RiskMap.App;

/// <summary>Construit les étapes du scan : les vrais modules réglés par les paramètres, ou les données d'exemple (mode démo).</summary>
static class Stages
{
    public static PipelineStages Create(bool demo, RiskMapSettings settings, IProgress<string>? progress)
    {
        if (demo)
            return new PipelineStages(new FakeHostDiscovery(), new FakePortScanner(), new FakeOsDetector(), new FakeHostAnalyzer());

        var scanner = new TcpPortScanner
        {
            ConnectTimeoutMs = settings.Scan.ConnectTimeoutMs,
            BannerTimeoutMs = settings.Scan.BannerTimeoutMs,
        };
        scanner.AddPorts(settings.Scan.ExtraPorts);

        return new PipelineStages(
            new PingSweepDiscovery { TimeoutMs = settings.Scan.PingTimeoutMs, ArpFallback = settings.Scan.ArpFallback },
            scanner,
            new OsDetector(),
            HostAnalyzer.Create(settings, progress));
    }
}
