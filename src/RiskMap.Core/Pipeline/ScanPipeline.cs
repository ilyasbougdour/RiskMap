using RiskMap.Core.Contracts;
using RiskMap.Core.Models;

namespace RiskMap.Core.Pipeline;

/// <summary>Les quatre étapes à brancher. Vraies ou fausses implémentations, au choix.</summary>
public record PipelineStages(
    IHostDiscovery Discovery,
    IPortScanner Scanner,
    IOsDetector OsDetector,
    IHostAnalyzer Analyzer);

/// <summary>
/// Enchaîne les étapes : découverte, scan des ports, détection du système, analyse, synthèse globale.
/// Une erreur sur une machine n'arrête pas le scan : elle est signalée et on passe à la suivante.
/// Seule l'annulation par l'utilisateur arrête tout.
/// </summary>
public class ScanPipeline
{
    private readonly PipelineStages _stages;

    /// <summary>Nombre de machines scannées en même temps.</summary>
    public int MaxParallelHosts { get; set; } = 16;

    /// <summary>Avancement de 0 à 100, pour une barre de progression (facultatif).</summary>
    public IProgress<double>? Percent { get; set; }

    public ScanPipeline(PipelineStages stages) => _stages = stages;

    public async Task<ScanResult> RunAsync(string target, IProgress<string>? progress = null, CancellationToken ct = default)
    {
        var result = new ScanResult { Target = target, StartedAt = DateTime.Now };

        // 1. Découverte (0 → 20 %)
        Percent?.Report(0);
        progress?.Report($"Découverte des machines sur {target}...");
        result.Hosts = await _stages.Discovery.DiscoverAsync(target, progress, ct);
        progress?.Report(result.Hosts.Count == 0
            ? "Aucune machine n'a répondu."
            : $"{result.Hosts.Count} machine(s) trouvée(s).");
        Percent?.Report(20);

        // 2. Scan des ports et système d'exploitation (20 → 60 %), plusieurs machines en parallèle.
        var scanned = 0;
        using (var limit = new SemaphoreSlim(MaxParallelHosts))
        {
            await Task.WhenAll(result.Hosts.Select(async host =>
            {
                await limit.WaitAsync(ct);
                try
                {
                    await _stages.Scanner.ScanAsync(host, ct);
                    _stages.OsDetector.Detect(host);
                    progress?.Report($"{host.IpAddress} : {host.Services.Count} port(s) ouvert(s).");
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    progress?.Report($"{host.IpAddress} : erreur pendant le scan ({ex.Message}).");
                }
                finally
                {
                    limit.Release();
                    Percent?.Report(20 + 40.0 * Interlocked.Increment(ref scanned) / result.Hosts.Count);
                }
            }));
        }

        // 3. Analyse machine par machine (60 → 95 %) : la base NVD limite le nombre de requêtes.
        for (var i = 0; i < result.Hosts.Count; i++)
        {
            var host = result.Hosts[i];
            progress?.Report($"Analyse de {host.IpAddress} ({i + 1}/{result.Hosts.Count})...");
            try
            {
                await _stages.Analyzer.AnalyzeAsync(host, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                progress?.Report($"{host.IpAddress} : erreur pendant l'analyse ({ex.Message}).");
            }
            Percent?.Report(60 + 35.0 * (i + 1) / result.Hosts.Count);
        }

        // 4. Synthèse globale du réseau (facultative).
        if (_stages.Analyzer is INetworkAnalyzer network && result.Hosts.Count > 0)
        {
            progress?.Report("Synthèse globale du réseau...");
            try
            {
                await network.AnalyzeNetworkAsync(result, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                progress?.Report($"Synthèse globale impossible ({ex.Message}).");
            }
        }

        result.FinishedAt = DateTime.Now;
        Percent?.Report(100);
        progress?.Report("Scan terminé.");
        return result;
    }
}
