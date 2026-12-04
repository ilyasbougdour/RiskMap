using System.Net.Sockets;
using RiskMap.Core.Contracts;
using RiskMap.Core.Models;

namespace RiskMap.Scanner;

/// <summary>
/// Module Scanner — responsable : Ilyass.
/// Teste une liste de ports TCP et lit ce que chaque service annonce (sa bannière).
/// </summary>
public class TcpPortScanner : IPortScanner
{
    /// <summary>
    /// Ports testés par défaut, avec leur nom usuel. Ils couvrent tous les ports du fichier de règles,
    /// les services courants d'un réseau d'entreprise et ceux de la machine de démonstration (Metasploitable).
    /// </summary>
    public static IReadOnlyDictionary<int, string> DefaultPorts { get; } = new Dictionary<int, string>
    {
        [21] = "ftp", [22] = "ssh", [23] = "telnet", [25] = "smtp", [53] = "dns",
        [80] = "http", [110] = "pop3", [111] = "rpcbind", [135] = "msrpc", [139] = "netbios-ssn",
        [143] = "imap", [443] = "https", [445] = "smb", [465] = "smtps", [512] = "rexec",
        [513] = "rlogin", [514] = "rsh", [515] = "lpd", [587] = "submission", [631] = "ipp",
        [993] = "imaps", [995] = "pop3s", [1099] = "java-rmi", [1433] = "mssql", [1524] = "ingreslock",
        [2049] = "nfs", [2121] = "ftp", [2222] = "ssh", [3306] = "mysql", [3389] = "rdp",
        [3632] = "distccd", [5432] = "postgresql", [5900] = "vnc", [5901] = "vnc", [5985] = "winrm",
        [6000] = "x11", [6379] = "redis", [6667] = "irc", [8000] = "http-alt", [8008] = "http-alt",
        [8009] = "ajp", [8080] = "http-alt", [8081] = "http-alt", [8180] = "http-alt", [8443] = "https-alt",
        [8888] = "http-alt", [9100] = "jetdirect", [9200] = "elasticsearch", [9443] = "https-alt",
        [10000] = "webmin", [11211] = "memcached", [27017] = "mongodb",
    };

    /// <summary>Ports testés, avec leur nom usuel. Modifiable (ex. ports supplémentaires des paramètres).</summary>
    public Dictionary<int, string> Ports { get; set; } = new(DefaultPorts);

    public int ConnectTimeoutMs { get; set; } = 1000;

    /// <summary>
    /// Attente maximum d'une bannière. Elle est longue exprès : beaucoup de services (Telnet, SMTP, MySQL, ProFTPD...)
    /// cherchent le nom DNS du client avant de saluer ; sur un réseau de labo sans DNS, ils répondent après 10 à 20 s.
    /// Un service qui répond vite n'attend pas : le délai ne coûte que sur les services lents.
    /// </summary>
    public int BannerTimeoutMs { get; set; } = 25000;

    /// <summary>Connexions ouvertes en même temps, toutes machines confondues (le pipeline scanne plusieurs machines à la fois).</summary>
    public int MaxConcurrentConnections { get; set; } = 512;

    private SemaphoreSlim? _connections;

    /// <summary>Ajoute des ports à tester, ex. « 8001, 9443 » (les ports invalides sont ignorés).</summary>
    public void AddPorts(string? list)
    {
        if (string.IsNullOrWhiteSpace(list)) return;
        foreach (var part in list.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
        {
            if (int.TryParse(part, out var port) && port is > 0 and <= 65535)
                Ports.TryAdd(port, "inconnu");
        }
    }

    public async Task ScanAsync(Host host, CancellationToken ct)
    {
        // Plusieurs machines sont scannées en même temps : création unique, même en cas d'appels simultanés.
        LazyInitializer.EnsureInitialized(ref _connections, () => new SemaphoreSlim(MaxConcurrentConnections));

        // Tous les ports sont testés en même temps : le scan d'une machine dure
        // environ ConnectTimeoutMs (+ lecture des bannières), et non la somme des délais.
        var tasks = Ports.Select(p => ScanPortAsync(host.IpAddress, p.Key, p.Value, ct));
        var results = await Task.WhenAll(tasks);

        // Ports fermés ou filtrés = null : on ne garde que les ouverts, triés par numéro.
        // On garde la bannière brute : c'est le module Analyse qui l'interprète.
        host.Services = results.OfType<Service>().OrderBy(s => s.Port).ToList();
    }

    /// <summary>Teste un port. Renvoie le service s'il est ouvert, null s'il est fermé ou filtré.</summary>
    private async Task<Service?> ScanPortAsync(string ip, int port, string name, CancellationToken ct)
    {
        await _connections!.WaitAsync(ct);
        try
        {
            using var client = new TcpClient();
            using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                timeout.CancelAfter(ConnectTimeoutMs);
                try
                {
                    await client.ConnectAsync(ip, port, timeout.Token);
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    return null; // délai dépassé : port filtré (pare-feu) ou machine qui ne répond pas
                }
                catch (SocketException)
                {
                    return null; // connexion refusée : port fermé
                }
                // Si c'est l'utilisateur qui a annulé (ct), l'exception remonte et arrête le scan.
            }

            var service = new Service { Port = port, Name = name };
            try
            {
                service.RawBanner = await BannerGrabber.ReadAsync(client, port, BannerTimeoutMs, ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception)
            {
                // Bannière illisible : le port reste ouvert, RawBanner reste null.
            }
            return service;
        }
        finally
        {
            _connections.Release();
        }
    }
}
