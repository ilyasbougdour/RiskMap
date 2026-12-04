using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using RiskMap.Core.Contracts;
using RiskMap.Core.Models;

namespace RiskMap.Discovery;

/// <summary>
/// Module Découverte — responsable : Aida.
/// Trouve les machines actives d'un réseau en envoyant un ping à chaque adresse.
///
/// Beaucoup de machines ne répondent pas au ping (le pare-feu de Windows le bloque par défaut).
/// Sur un réseau local, elles répondent quand même à l'ARP : pour envoyer le ping, Windows a dû demander
/// leur adresse MAC. Après le ping, on relit donc la table ARP pour les retrouver.
/// </summary>
public class PingSweepDiscovery : IHostDiscovery
{
    /// <summary>Temps d'attente maximum d'une réponse au ping, en millisecondes.</summary>
    public int TimeoutMs { get; set; } = 1000;

    /// <summary>Nombre de pings envoyés en même temps.</summary>
    public int MaxParallelPings { get; set; } = 64;

    /// <summary>Retrouver par ARP les machines du réseau local qui ne répondent pas au ping.</summary>
    public bool ArpFallback { get; set; } = true;

    private static readonly MacVendorLookup Vendors = new();

    public async Task<List<Host>> DiscoverAsync(string target, IProgress<string>? progress, CancellationToken ct)
    {
        var addresses = SubnetHelper.Expand(target);
        progress?.Report($"Ping de {addresses.Count} adresse(s)...");

        // Le « portier » : au plus MaxParallelPings pings en même temps.
        using var limiter = new SemaphoreSlim(MaxParallelPings);

        // Collection prévue pour être remplie par plusieurs tâches à la fois.
        var found = new ConcurrentDictionary<string, Host>();

        var tasks = addresses.Select(async ip =>
        {
            await limiter.WaitAsync(ct); // attend qu'une place se libère
            try
            {
                using var ping = new Ping();
                var reply = await ping.SendPingAsync(ip, TimeSpan.FromMilliseconds(TimeoutMs), cancellationToken: ct);
                if (reply.Status != IPStatus.Success) return;

                var host = new Host { IpAddress = ip.ToString(), Ttl = reply.Options?.Ttl };
                await CompleteAsync(host, ip, ct);
                found.TryAdd(host.IpAddress, host);
                progress?.Report($"Machine trouvée : {ip}");
            }
            catch (PingException) { /* adresse injoignable : on ignore */ }
            finally { limiter.Release(); } // toujours rendre la place
        });

        await Task.WhenAll(tasks); // attend la fin de tous les pings

        if (ArpFallback)
            await FindSilentHostsAsync(addresses, found, progress, ct);

        // Une seule adresse demandée explicitement : on la scanne même si elle ne répond ni au ping ni à l'ARP
        // (machine Windows d'un autre réseau, pare-feu), comme « nmap -Pn ».
        if (addresses.Count == 1 && found.IsEmpty)
        {
            var host = new Host { IpAddress = addresses[0].ToString() };
            await CompleteAsync(host, addresses[0], ct);
            found.TryAdd(host.IpAddress, host);
            progress?.Report($"{host.IpAddress} ne répond pas au ping : elle est scannée quand même (adresse demandée).");
        }

        // Tri par adresse IP.
        return found.Values.OrderBy(h => SubnetHelper.ToUInt(IPAddress.Parse(h.IpAddress))).ToList();
    }

    /// <summary>Ajoute les machines qui ont répondu à l'ARP mais pas au ping (même sous-réseau uniquement).</summary>
    private async Task FindSilentHostsAsync(List<IPAddress> addresses, ConcurrentDictionary<string, Host> found,
                                            IProgress<string>? progress, CancellationToken ct)
    {
        var wanted = addresses.Select(a => a.ToString()).ToHashSet();
        var candidates = ArpTable.ReadCache()
            .Where(e => wanted.Contains(e.Ip.ToString()) && !found.ContainsKey(e.Ip.ToString()))
            .ToList();
        if (candidates.Count == 0) return;

        progress?.Report($"Vérification par ARP de {candidates.Count} machine(s) qui ne répondent pas au ping...");
        foreach (var (ip, _) in candidates)
        {
            ct.ThrowIfCancellationRequested();
            // La table ARP peut contenir une machine partie depuis : on redemande pour être sûr.
            var mac = await Task.Run(() => ArpTable.GetMac(ip), ct);
            if (mac == null) continue;

            var host = new Host { IpAddress = ip.ToString(), MacAddress = mac };
            await CompleteAsync(host, ip, ct);
            if (found.TryAdd(host.IpAddress, host))
                progress?.Report($"Machine trouvée par ARP (elle bloque le ping) : {ip}");
        }
    }

    /// <summary>Adresse MAC, fabricant et nom d'hôte.</summary>
    private static async Task CompleteAsync(Host host, IPAddress ip, CancellationToken ct)
    {
        host.MacAddress ??= ArpTable.GetMac(ip);
        host.Vendor = Vendors.Find(host.MacAddress);

        // Le nom d'hôte échoue souvent : on limite l'attente à 2 secondes.
        try
        {
            using var dnsCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            dnsCts.CancelAfter(2000);
            var entry = await Dns.GetHostEntryAsync(ip.ToString(), dnsCts.Token);
            if (!string.IsNullOrWhiteSpace(entry.HostName) && entry.HostName != ip.ToString())
                host.Hostname = entry.HostName;
        }
        catch (Exception) when (!ct.IsCancellationRequested) { /* pas de nom : ce n'est pas grave */ }
    }
}

/// <summary>Découpe une notation CIDR en adresses IP.</summary>
public static class SubnetHelper
{
    public static List<IPAddress> Expand(string cidr)
    {
        if (string.IsNullOrWhiteSpace(cidr))
            throw new ArgumentException("La cible est vide.");

        // "192.168.56.0/24" devient ["192.168.56.0", "24"]
        var parts = cidr.Trim().Split('/');

        if (!IPAddress.TryParse(parts[0], out var ip) || ip.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException($"Adresse IPv4 invalide : {parts[0]}");

        // Une adresse seule : on renvoie une liste avec une seule machine.
        if (parts.Length == 1)
            return new List<IPAddress> { ip };

        if (parts.Length != 2 || !int.TryParse(parts[1], out var prefix) || prefix < 0 || prefix > 32)
            throw new ArgumentException($"Notation CIDR invalide : {cidr}");

        if (prefix < 16)
            throw new ArgumentException("Réseau trop grand (maximum /16).");

        uint address = ToUInt(ip);
        uint mask = prefix == 0 ? 0 : uint.MaxValue << (32 - prefix); // /24 donne 255.255.255.0
        uint network = address & mask;                                // adresse du réseau
        uint broadcast = network | ~mask;                             // adresse de broadcast

        var result = new List<IPAddress>();

        if (prefix == 32) { result.Add(FromUInt(network)); return result; }
        if (prefix == 31) { result.Add(FromUInt(network)); result.Add(FromUInt(broadcast)); return result; }

        for (uint a = network + 1; a < broadcast; a++)
            result.Add(FromUInt(a));

        return result;
    }

    // 192.168.56.1 devient un entier de 32 bits.
    internal static uint ToUInt(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
    }

    internal static IPAddress FromUInt(uint v) =>
        new(new[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v });
}

/// <summary>Lit l'adresse MAC d'une machine du même sous-réseau (fonctions ARP de Windows).</summary>
public static class ArpTable
{
    // On « emprunte » des fonctions de Windows (iphlpapi.dll).
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern int SendARP(uint destIp, uint srcIp, byte[] macAddr, ref int physicalAddrLen);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern int GetIpNetTable(IntPtr table, ref int size, bool order);

    /// <summary>Demande la MAC d'une adresse (requête ARP). Null si la machine ne répond pas ou est sur un autre réseau.</summary>
    public static string? GetMac(IPAddress ip)
    {
        if (!OperatingSystem.IsWindows()) return null;
        try
        {
            uint dest = BitConverter.ToUInt32(ip.GetAddressBytes(), 0);
            var mac = new byte[6];
            int len = mac.Length;

            // 0 = succès. Sinon la machine est sur un autre réseau ou ne répond pas à l'ARP.
            if (SendARP(dest, 0, mac, ref len) != 0 || len != 6 || mac.All(b => b == 0))
                return null;

            return Format(mac); // AA:BB:CC:DD:EE:FF
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>Entrées dynamiques de la table ARP de Windows (adresses récemment résolues sur les réseaux locaux).</summary>
    public static List<(IPAddress Ip, string Mac)> ReadCache()
    {
        var result = new List<(IPAddress, string)>();
        if (!OperatingSystem.IsWindows()) return result;

        int size = 0;
        GetIpNetTable(IntPtr.Zero, ref size, false); // première passe : taille nécessaire
        if (size <= 0) return result;

        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (GetIpNetTable(buffer, ref size, true) != 0) return result;
            var count = Marshal.ReadInt32(buffer);
            const int rowSize = 24; // MIB_IPNETROW : index, longueur MAC, MAC (8 octets), adresse, type
            for (var i = 0; i < count; i++)
            {
                var row = buffer + 4 + i * rowSize;
                var macLength = Marshal.ReadInt32(row, 4);
                var type = Marshal.ReadInt32(row, 20);
                if (type != 3 || macLength != 6) continue; // 3 = entrée dynamique (apprise par ARP)

                var mac = new byte[6];
                Marshal.Copy(row + 8, mac, 0, 6);
                if (mac.All(b => b == 0) || mac.All(b => b == 0xFF) || (mac[0] & 1) == 1) continue; // vide, diffusion, multicast

                var ip = new IPAddress(BitConverter.GetBytes(Marshal.ReadInt32(row, 16)));
                result.Add((ip, Format(mac)));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
        return result;
    }

    private static string Format(byte[] mac) => string.Join(":", mac.Select(b => b.ToString("X2")));
}

/// <summary>
/// Trouve le fabricant à partir des 3 premiers octets de l'adresse MAC (OUI).
/// Une petite liste intégrée couvre les machines virtuelles du labo ; la liste complète de l'IEEE
/// (data/oui.csv, copiée à côté de l'exécutable) couvre tous les fabricants.
/// </summary>
public class MacVendorLookup
{
    private readonly Dictionary<string, string> _map = new(StringComparer.OrdinalIgnoreCase)
    {
        ["080027"] = "PCS Systemtechnik (VirtualBox)",
        ["0A0027"] = "VirtualBox (carte hôte)",
        ["525400"] = "QEMU/KVM",
        ["005056"] = "VMware",
        ["000C29"] = "VMware",
        ["000569"] = "VMware",
        ["001C14"] = "VMware",
        ["001C42"] = "Parallels",
        ["00155D"] = "Microsoft (Hyper-V)",
    };

    public MacVendorLookup() : this(Path.Combine(AppContext.BaseDirectory, "data", "oui.csv")) { }

    public MacVendorLookup(string path)
    {
        if (!File.Exists(path)) return;

        // Format IEEE : Registry,Assignment,Organization Name,Organization Address
        foreach (var line in File.ReadLines(path).Skip(1)) // Skip(1) = on saute l'en-tête
        {
            var cols = SplitCsv(line);
            if (cols.Count >= 3 && cols[1].Length == 6)
                _map.TryAdd(cols[1], cols[2].Trim()); // « 080027 » -> « PCS Systemtechnik GmbH » (la liste intégrée garde la priorité)
        }
    }

    /// <summary>Nombre de préfixes connus (pour vérifier que la liste complète est chargée).</summary>
    public int Count => _map.Count;

    public string? Find(string? mac)
    {
        if (string.IsNullOrWhiteSpace(mac)) return null;

        // « 08:00:27:AA:BB:CC » -> « 080027 »
        var clean = mac.Replace(":", "").Replace("-", "");
        if (clean.Length < 6) return null;

        if (_map.TryGetValue(clean[..6], out var vendor)) return vendor;

        // Bit « administré localement » : adresse aléatoire (téléphones, Windows) ou virtuelle, pas de fabricant.
        var isLocal = byte.TryParse(clean[..2], System.Globalization.NumberStyles.HexNumber, null, out var first) && (first & 0x02) != 0;
        return isLocal ? "Adresse aléatoire ou virtuelle" : null;
    }

    // Découpe une ligne CSV en tenant compte des guillemets : "Foo, Inc.",bar
    private static List<string> SplitCsv(string line)
    {
        var result = new List<string>();
        var current = new System.Text.StringBuilder();
        bool inQuotes = false;

        foreach (var c in line)
        {
            if (c == '"') inQuotes = !inQuotes;
            else if (c == ',' && !inQuotes) { result.Add(current.ToString()); current.Clear(); }
            else current.Append(c);
        }
        result.Add(current.ToString());
        return result;
    }
}
