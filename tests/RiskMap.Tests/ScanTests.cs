using System.Net;
using System.Text;
using RiskMap.Core.Models;
using RiskMap.Discovery;
using RiskMap.Scanner;

namespace RiskMap.Tests;

public class SubnetTests
{
    [Fact]
    public void Slash24_gives_254_hosts() => Assert.Equal(254, SubnetHelper.Expand("192.168.56.0/24").Count);

    [Fact]
    public void Network_and_broadcast_are_skipped() =>
        Assert.Equal(new[] { "192.168.56.1", "192.168.56.2" }, SubnetHelper.Expand("192.168.56.0/30").Select(a => a.ToString()));

    [Fact]
    public void Any_address_of_the_network_works() =>
        Assert.Equal("192.168.56.1", SubnetHelper.Expand("192.168.56.77/24")[0].ToString());

    [Fact]
    public void Single_address() => Assert.Equal("10.0.0.5", SubnetHelper.Expand("10.0.0.5").Single().ToString());

    [Fact]
    public async Task Explicit_single_address_is_kept_even_without_ping_reply()
    {
        // 192.0.2.1 : adresse réservée à la documentation (TEST-NET-1), qui ne répond jamais.
        var hosts = await new PingSweepDiscovery { TimeoutMs = 300 }.DiscoverAsync("192.0.2.1", null, CancellationToken.None);
        var host = Assert.Single(hosts);
        Assert.Equal("192.0.2.1", host.IpAddress);
        Assert.Null(host.Ttl);
    }

    [Theory]
    [InlineData("192.168.56.0/15")] // trop grand
    [InlineData("192.168.56.0/33")]
    [InlineData("abc")]
    [InlineData("")]
    public void Invalid_targets_are_refused(string target) =>
        Assert.Throws<ArgumentException>(() => SubnetHelper.Expand(target));
}

public class MacVendorTests
{
    private static readonly MacVendorLookup Lookup = new("fichier-absent.csv");

    [Fact]
    public void Lab_hypervisors_are_known_without_the_full_list()
    {
        Assert.Equal("PCS Systemtechnik (VirtualBox)", Lookup.Find("08:00:27:3A:5B:01"));
        Assert.Equal("VMware", Lookup.Find("00-0C-29-FA-DD-2A"));
    }

    [Fact]
    public void Random_addresses_have_no_vendor() =>
        Assert.Equal("Adresse aléatoire ou virtuelle", Lookup.Find("DA:A1:19:00:11:22"));

    [Fact]
    public void Ieee_csv_is_read()
    {
        var path = Path.GetTempFileName();
        File.WriteAllText(path, "Registry,Assignment,Organization Name,Organization Address\nMA-L,3CD92B,\"Hewlett Packard\",\"11445 Compaq Center Drive, Houston\"\n");
        Assert.Equal("Hewlett Packard", new MacVendorLookup(path).Find("3C:D9:2B:10:20:30"));
    }
}

public class OsDetectorTests
{
    [Fact]
    public void Metasploitable_is_ubuntu_with_its_version_from_telnet()
    {
        var host = new Host
        {
            Ttl = 64,
            Services =
            {
                new Service { Port = 22, Name = "ssh", RawBanner = "SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1" },
                new Service { Port = 23, Name = "telnet", RawBanner = "Ubuntu 8.04 metasploitable login:" },
            },
        };
        new OsDetector().Detect(host);
        Assert.Equal("Linux (Ubuntu 8.04)", host.Os.Name);
        Assert.Equal(InfoState.Identified, host.Os.State);
        Assert.Contains("TTL 64", host.Os.Clues);
    }

    [Fact]
    public void Windows_from_ttl_and_ports()
    {
        var host = new Host { Ttl = 128, Services = { new Service { Port = 135 }, new Service { Port = 445 }, new Service { Port = 3389 } } };
        new OsDetector().Detect(host);
        Assert.Equal("Windows", host.Os.Name);
        Assert.Contains("ports 135 + 445 + 3389 ouverts", host.Os.Clues);
    }

    [Fact]
    public void Windows_version_from_the_smb_session()
    {
        var host = new Host { Ttl = 128, Services = { new Service { Port = 445, RawBanner = "Windows Server 2003 5.2 (Windows Server 2003 3790 Service Pack 2)" } } };
        new OsDetector().Detect(host);
        Assert.Equal("Windows (Server 2003)", host.Os.Name);
    }

    [Fact]
    public void Hp_network_card_alone_is_not_a_printer()
    {
        var pc = new Host { Ttl = 128, Vendor = "Hewlett Packard", Services = { new Service { Port = 3389 } } };
        new OsDetector().Detect(pc);
        Assert.Equal("Windows", pc.Os.Name);

        var printer = new Host { Ttl = 255, Vendor = "Hewlett Packard", Services = { new Service { Port = 9100 } } };
        new OsDetector().Detect(printer);
        Assert.Equal("Imprimante (HP)", printer.Os.Name);
    }

    [Fact]
    public void No_clue_means_undetermined()
    {
        var host = new Host();
        new OsDetector().Detect(host);
        Assert.Equal(InfoState.Undetermined, host.Os.State);
    }
}

public class ProbeParsingTests
{
    [Fact]
    public void Dns_version_bind_answer_is_read()
    {
        // Réponse TCP : longueur, en-tête (1 question, 1 réponse), question version.bind CH TXT, réponse TXT « 9.4.2 ».
        var dns = new List<byte> { 0x52, 0x4D, 0x84, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00 };
        dns.AddRange(new byte[] { 7 }.Concat(Encoding.ASCII.GetBytes("version")).Concat(new byte[] { 4 }).Concat(Encoding.ASCII.GetBytes("bind")).Concat(new byte[] { 0, 0x00, 0x10, 0x00, 0x03 }));
        dns.AddRange(new byte[] { 0xC0, 0x0C, 0x00, 0x10, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x05 });
        dns.AddRange(Encoding.ASCII.GetBytes("9.4.2"));
        var tcp = new List<byte> { (byte)(dns.Count >> 8), (byte)dns.Count };
        tcp.AddRange(dns);
        Assert.Equal("9.4.2", DnsVersionProbe.Parse(tcp.ToArray()));
    }

    [Fact]
    public void Dns_refusal_means_hidden_version()
    {
        var refused = new byte[] { 0x00, 0x0C, 0x52, 0x4D, 0x84, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
        Assert.Equal(DnsVersionProbe.Refused, DnsVersionProbe.Parse(refused));
    }

    [Fact]
    public void Smb_session_strings_are_read()
    {
        // NetBIOS (4) + en-tête SMB (32) + WordCount 3 + 6 octets + ByteCount + chaînes ASCII.
        var strings = Encoding.ASCII.GetBytes("Unix\0Samba 3.0.20-Debian\0WORKGROUP\0");
        var smb = new byte[32];
        smb[0] = 0xFF; smb[1] = (byte)'S'; smb[2] = (byte)'M'; smb[3] = (byte)'B'; smb[4] = 0x73; smb[10] = 0x01; smb[11] = 0x40;
        var body = new List<byte>(smb) { 3, 0xFF, 0, 0, 0, 0, 0, (byte)strings.Length, 0 };
        body.AddRange(strings);
        var message = new List<byte> { 0, 0, (byte)(body.Count >> 8), (byte)body.Count };
        message.AddRange(body);
        Assert.Equal("Samba 3.0.20-Debian (Unix)", SmbProbe.ParseNativeStrings(message.ToArray()));
    }

    [Fact]
    public void Scanner_covers_every_port_of_the_rules_file()
    {
        var rules = RiskMap.Analysis.Scoring.RiskRules.LoadOrDefault();
        var missing = rules.PortRules.Select(r => r.Port).Where(p => !TcpPortScanner.DefaultPorts.ContainsKey(p)).ToList();
        Assert.Empty(missing);
    }

    [Fact]
    public void Extra_ports_from_the_settings_are_added()
    {
        var scanner = new TcpPortScanner();
        scanner.AddPorts("8001, 9090;abc 70000");
        Assert.Contains(8001, scanner.Ports.Keys);
        Assert.Contains(9090, scanner.Ports.Keys);
        Assert.DoesNotContain(70000, scanner.Ports.Keys);
    }
}

public class LiveLoopbackScanTest
{
    /// <summary>Vrai scan d'un petit serveur local qui imite vsftpd : connexion, bannière, port fermé.</summary>
    [Fact]
    public async Task Scanner_reads_a_real_banner_on_loopback()
    {
        var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var server = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            var hello = Encoding.ASCII.GetBytes("220 (vsFTPd 2.3.4)\r\n");
            await client.GetStream().WriteAsync(hello);
            await Task.Delay(200);
        });

        var scanner = new TcpPortScanner { Ports = new() { [port] = "ftp" }, BannerTimeoutMs = 3000 };
        var host = new Host { IpAddress = "127.0.0.1" };
        await scanner.ScanAsync(host, CancellationToken.None);
        listener.Stop();
        await server;

        var service = Assert.Single(host.Services);
        Assert.Equal("220 (vsFTPd 2.3.4)", service.RawBanner);
    }
}
