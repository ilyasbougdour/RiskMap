using System.Text.Json;
using RiskMap.Analysis;
using RiskMap.Analysis.Ai;
using RiskMap.Analysis.Cve;
using RiskMap.Analysis.Scoring;
using RiskMap.Core.Models;

namespace RiskMap.Tests;

/// <summary>Bannière → logiciel + version, avec de vraies bannières (Metasploitable 2, Ubuntu, Windows, imprimante...).</summary>
public class BannerParserTests
{
    private static Service Parse(string? banner, int port, string? name = null)
    {
        var service = new Service { Port = port, Name = name, RawBanner = banner };
        new BannerParser().Identify(service);
        return service;
    }

    [Theory]
    [InlineData("220 (vsFTPd 2.3.4)", 21, "ftp", "vsftpd", "2.3.4")]
    [InlineData("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", 22, "ssh", "OpenSSH", "8.9p1")]
    [InlineData("SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1", 22, "ssh", "OpenSSH", "4.7p1")]
    [InlineData("SSH-2.0-OpenSSH_for_Windows_8.1", 22, "ssh", "OpenSSH", "8.1")]
    [InlineData("SSH-2.0-dropbear_2019.78", 22, "ssh", "Dropbear SSH", "2019.78")]
    [InlineData("Apache/2.2.8 (Ubuntu) DAV/2", 80, "http", "Apache httpd", "2.2.8")]
    [InlineData("nginx/1.18.0 (Ubuntu)", 443, "https", "nginx", "1.18.0")]
    [InlineData("Microsoft-IIS/10.0", 80, "http", "Microsoft IIS", "10.0")]
    [InlineData("Microsoft-HTTPAPI/2.0", 80, "http", "Microsoft HTTPAPI", "2.0")]
    [InlineData("PHP/7.4.3", 8080, "http-alt", "PHP", "7.4.3")]
    [InlineData("5.0.51a-3ubuntu5", 3306, "mysql", "MySQL", "5.0.51a")]
    [InlineData("5.5.5-10.3.39-MariaDB-0+deb10u1", 3306, "mysql", "MariaDB", "10.3.39")]
    [InlineData("220 ProFTPD 1.3.1 Server (Debian) [::ffff:192.168.56.128]", 2121, "ftp", "ProFTPD", "1.3.1")]
    [InlineData("9.4.2", 53, "dns", "ISC BIND", "9.4.2")]
    [InlineData("dnsmasq-2.80", 53, "dns", "dnsmasq", "2.80")]
    [InlineData("Samba 3.0.20-Debian (Unix)", 445, "smb", "Samba", "3.0.20")]
    [InlineData("Redis 6.0.9", 6379, "redis", "Redis", "6.0.9")]
    public void Identified(string banner, int port, string name, string product, string version)
    {
        var s = Parse(banner, port, name);
        Assert.Equal(InfoState.Identified, s.VersionState);
        Assert.Equal(product, s.Product);
        Assert.Equal(version, s.Version);
    }

    [Theory]
    [InlineData("nginx", 80, "http", "nginx")]
    [InlineData("Apache", 80, "http", "Apache httpd")]
    [InlineData("HP HTTP Server; HP LaserJet Pro M404dn", 80, "http", "HP HTTP Server")]
    [InlineData("Apache-Coyote/1.1", 8180, "http-alt", "Apache Tomcat")]
    [InlineData("220 metasploitable.localdomain ESMTP Postfix (Ubuntu)", 25, "smtp", "Postfix")]
    [InlineData("+OK Dovecot ready.", 110, "pop3", "Dovecot")]
    [InlineData("version.bind refusé", 53, "dns", "Serveur DNS")]
    public void Hidden_version_is_a_good_practice_but_not_identified(string banner, int port, string name, string product)
    {
        var s = Parse(banner, port, name);
        Assert.Equal(InfoState.Hidden, s.VersionState);
        Assert.Equal(product, s.Product);
        Assert.Null(s.Version);
    }

    [Theory]
    [InlineData(null, 445, "smb")]
    [InlineData("", 135, "msrpc")]
    [InlineData("metasploitable login:", 23, "telnet")]
    [InlineData(":irc.Metasploitable.LAN NOTICE AUTH :*** Looking up your hostname...", 6667, "irc")]
    public void Unreadable_banner_is_undetermined(string? banner, int port, string name)
    {
        var s = Parse(banner, port, name);
        Assert.Equal(InfoState.Undetermined, s.VersionState);
        Assert.Null(s.Version);
    }

    [Fact]
    public void Vnc_announces_only_its_protocol()
    {
        var s = Parse("RFB 003.003", 5900, "vnc");
        Assert.Equal("VNC", s.Product);
        Assert.Equal(InfoState.Undetermined, s.VersionState); // la version du logiciel n'est jamais annoncée
    }

    [Fact]
    public void Mysql_rule_does_not_apply_to_other_ports()
    {
        var s = Parse("5.0.51a-3ubuntu5", 21, "ftp");
        Assert.NotEqual("MySQL", s.Product);
    }
}

public class ProductCatalogTests
{
    [Fact]
    public void OpenSsh_update_is_split_like_the_nvd() =>
        Assert.Equal(new[] { "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*" }, ProductCatalog.CpesFor("OpenSSH", "8.9p1"));

    [Fact]
    public void Mysql_is_searched_under_both_vendors() =>
        Assert.Equal(new[] { "cpe:2.3:a:oracle:mysql:5.0.51a:*:*:*:*:*:*:*", "cpe:2.3:a:mysql:mysql:5.0.51a:*:*:*:*:*:*:*" },
                     ProductCatalog.CpesFor("MySQL", "5.0.51a"));

    [Theory]
    [InlineData("ProFTPD", "1.3.3c", "cpe:2.3:a:proftpd:proftpd:1.3.3:c:*:*:*:*:*:*")]
    [InlineData("ISC BIND", "9.11.5-P4", "cpe:2.3:a:isc:bind:9.11.5:p4:*:*:*:*:*:*")]
    [InlineData("vsftpd", "2.3.4", "cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*")]
    [InlineData("Apache httpd", "2.2.8", "cpe:2.3:a:apache:http_server:2.2.8:*:*:*:*:*:*:*")]
    public void First_cpe(string product, string version, string expected) =>
        Assert.Equal(expected, ProductCatalog.CpesFor(product, version)[0]);

    [Theory]
    [InlineData("Microsoft HTTPAPI", "2.0")]  // reconnu, mais pas de correspondance NVD utile
    [InlineData("logiciel inconnu", "1.0")]
    [InlineData("nginx", null)]               // pas de version : pas de recherche
    public void No_cpe(string product, string? version) =>
        Assert.Empty(ProductCatalog.CpesFor(product, version));
}

public class NvdParsingTests
{
    // Extrait réduit d'une vraie réponse de l'API CVE 2.0 de la NVD.
    private const string Sample = """
        { "resultsPerPage": 3, "startIndex": 0, "totalResults": 3, "vulnerabilities": [
          { "cve": { "id": "CVE-2024-6387", "published": "2024-07-01T13:15:01.683", "vulnStatus": "Modified",
                     "cisaExploitAdd": "2025-01-01",
                     "descriptions": [ { "lang": "es", "value": "texto" }, { "lang": "en", "value": "A signal handler race condition was found in OpenSSH's server (sshd)." } ],
                     "metrics": { "cvssMetricV31": [ { "source": "secalert@redhat.com", "type": "Secondary",
                                  "cvssData": { "version": "3.1", "baseScore": 8.1, "baseSeverity": "HIGH" } } ] } } },
          { "cve": { "id": "CVE-2008-3844", "published": "2008-08-27T20:41:00.000", "vulnStatus": "Modified",
                     "descriptions": [ { "lang": "en", "value": "Certain Red Hat packages of OpenSSH contain a backdoor." } ],
                     "metrics": { "cvssMetricV2": [ { "source": "nvd@nist.gov", "type": "Primary",
                                  "cvssData": { "version": "2.0", "baseScore": 9.3 }, "baseSeverity": "HIGH" } ] } } },
          { "cve": { "id": "CVE-2099-0001", "vulnStatus": "Rejected", "descriptions": [], "metrics": {} } }
        ] }
        """;

    private static List<Vulnerability> ParseAll()
    {
        using var doc = JsonDocument.Parse(Sample);
        return doc.RootElement.GetProperty("vulnerabilities").EnumerateArray()
            .Select(v => NvdClient.Parse(v.GetProperty("cve")))
            .OfType<Vulnerability>()
            .ToList();
    }

    [Fact]
    public void Reads_id_score_severity_description_and_exploitation()
    {
        var v = ParseAll()[0];
        Assert.Equal("CVE-2024-6387", v.CveId);
        Assert.Equal(8.1, v.CvssScore);
        Assert.Equal("HIGH", v.Severity);
        Assert.Equal("3.1", v.CvssVersion);
        Assert.True(v.KnownExploited);
        Assert.StartsWith("A signal handler", v.Description); // la description en anglais, pas l'espagnole
        Assert.Equal(new DateTime(2024, 7, 1), v.Published!.Value.Date);
    }

    [Fact]
    public void Cvss2_score_uses_the_same_bands_as_the_specification()
    {
        var v = ParseAll()[1];
        Assert.Equal("2.0", v.CvssVersion);
        Assert.Equal("CRITICAL", v.Severity); // 9,3 : « critique (9,0 à 10) » selon le cahier des charges
        Assert.False(v.KnownExploited);
    }

    [Fact]
    public void Rejected_cves_are_ignored() => Assert.Equal(2, ParseAll().Count);
}

public class RiskScorerTests
{
    private static readonly RiskScorer Scorer = new(RiskRules.Default());

    private static Service Web(params double[] cvss) => new()
    {
        Port = 80, Name = "http", Product = "Apache httpd", Version = "2.2.8", VersionState = InfoState.Identified,
        CveLookup = CveLookupState.Done,
        Vulnerabilities = cvss.Select((c, i) => new Vulnerability { CveId = $"CVE-2020-000{i}", CvssScore = c, Severity = NvdClient.SeverityOf(c) }).ToList(),
    };

    [Fact]
    public void Example_of_the_specification_telnet_plus_high_cve_gives_55_high()
    {
        // « une machine avec le port 23 ouvert (30 points) et un serveur web touché par une CVE élevée (25 points)
        //   obtient 55 points et est classée risque élevé »
        var host = new Host { Services = { new Service { Port = 23, Name = "telnet" }, Web(7.5) } };
        var risk = Scorer.Score(host);
        Assert.Equal(55, risk.Score);
        Assert.Equal(RiskLevel.High, risk.Level);
    }

    [Fact]
    public void Only_the_worst_cve_of_a_service_counts()
    {
        var risk = Scorer.Score(new Host { Services = { Web(9.8, 7.5, 5.0, 5.0) } });
        Assert.Equal(40, risk.Score);
        Assert.Contains(risk.Factors, f => f.Source == "cve" && f.Reason.Contains("3 autre(s) CVE"));
    }

    [Fact]
    public void Hidden_version_adds_no_points_but_is_reported_as_unknown_risk()
    {
        var host = new Host { Services = { new Service { Port = 443, Name = "https", Product = "nginx", VersionState = InfoState.Hidden } } };
        var risk = Scorer.Score(host);
        Assert.Equal(0, risk.Score);
        Assert.Contains(risk.Factors, f => f.Source == "unknown" && f.Reason.Contains("risque réel inconnu") && f.Reason.Contains("version masquée"));
    }

    [Theory]
    [InlineData(19, RiskLevel.Low)]
    [InlineData(20, RiskLevel.Medium)]
    [InlineData(40, RiskLevel.High)]
    [InlineData(70, RiskLevel.Critical)]
    public void Levels_follow_the_thresholds(int score, RiskLevel expected) => Assert.Equal(expected, Scorer.LevelFor(score));

    [Fact]
    public void Exploited_cve_wins_between_two_of_the_same_band()
    {
        var a = new Vulnerability { CveId = "CVE-A", CvssScore = 9.8 };
        var b = new Vulnerability { CveId = "CVE-B", CvssScore = 9.0, KnownExploited = true };
        Assert.Equal("CVE-B", Scorer.WorstOf(new[] { a, b })!.CveId);
    }

    [Fact]
    public void Rules_file_of_the_repository_is_valid()
    {
        var rules = RiskRules.LoadOrDefault();
        Assert.True(rules.PortRules.Count >= 28);
        Assert.Equal(30, rules.RuleFor(23)!.Points);
        Assert.Equal(25, rules.RuleFor(445)!.Points);
        Assert.Equal(40, rules.CvePoints.Critical);
        Assert.Equal(25, rules.CvePoints.High);
        Assert.Equal(10, rules.CvePoints.Medium);
        Assert.All(rules.PortRules.Where(r => r.Points > 0), r => Assert.False(string.IsNullOrWhiteSpace(r.Advice)));
        Assert.Equal(rules.PortRules.Count, rules.PortRules.Select(r => r.Port).Distinct().Count());
    }
}

public class SummaryGuardTests
{
    [Fact]
    public void Invented_cves_are_removed_and_reported()
    {
        var allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "CVE-2011-2523" };
        var (text, removed) = SummaryGuard.Clean("Corriger cve-2011-2523 puis CVE-2023-99999 au plus vite.", allowed);
        Assert.Equal(1, removed);
        Assert.Contains("CVE-2011-2523", text);
        Assert.DoesNotContain("CVE-2023-99999", text);
        Assert.Contains(SummaryGuard.RemovedCveMarker, text);
        Assert.Contains("retirée", text);
    }

    [Fact]
    public void Markdown_and_reasoning_are_removed()
    {
        var (text, _) = SummaryGuard.Clean("<think>je réfléchis</think>## Résumé\n**Important** : `ssh`\n- point un\n* point deux", new HashSet<string>());
        Assert.Equal("Résumé\nImportant : ssh\n• point un\n• point deux", text);
    }
}

public class EndpointTests
{
    [Theory]
    [InlineData("http://localhost:11434", "http://localhost:11434/v1/chat/completions")]
    [InlineData("http://localhost:11434/v1/", "http://localhost:11434/v1/chat/completions")]
    [InlineData("localhost:1234/v1", "http://localhost:1234/v1/chat/completions")]
    [InlineData("https://api.openai.com/v1", "https://api.openai.com/v1/chat/completions")]
    [InlineData("https://api.groq.com/openai/v1/chat/completions", "https://api.groq.com/openai/v1/chat/completions")]
    [InlineData("https://generativelanguage.googleapis.com/v1beta/openai/", "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions")]
    public void Common_forms_are_accepted(string input, string expected) =>
        Assert.Equal(expected, ChatSummaryProvider.NormalizeEndpoint(input).ToString());

    [Theory]
    [InlineData("")]
    [InlineData("ftp://example.com")]
    public void Invalid_addresses_are_refused(string input) =>
        Assert.Throws<ArgumentException>(() => ChatSummaryProvider.NormalizeEndpoint(input));

    [Fact]
    public void Only_this_computer_counts_as_local()
    {
        Assert.False(new LocalSummaryProvider("http://localhost:11434", "llama3.2", TimeSpan.FromSeconds(30)).SendsDataOutside);
        Assert.False(new LocalSummaryProvider("http://127.0.0.1:1234/v1", "x", TimeSpan.FromSeconds(30)).SendsDataOutside);
        Assert.True(new LocalSummaryProvider("http://192.168.1.50:11434", "x", TimeSpan.FromSeconds(30)).SendsDataOutside);
        Assert.True(new ApiSummaryProvider("https://api.openai.com/v1", "gpt-4o-mini", "k", TimeSpan.FromSeconds(30)).SendsDataOutside);
    }
}
