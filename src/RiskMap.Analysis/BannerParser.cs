using System.Text.RegularExpressions;
using RiskMap.Core.Models;

namespace RiskMap.Analysis;

/// <summary>
/// Transforme une bannière brute en logiciel + version.
///
/// Trois issues possibles, affichées telles quelles dans le rapport :
///   Identified   : le logiciel et sa version sont connus → on peut chercher les CVE ;
///   Hidden       : le logiciel répond mais cache sa version (choix de l'administrateur) → risque inconnu, pas faible ;
///   Undetermined : bannière absente ou non reconnue (limite de notre outil) → on n'en conclut rien.
/// </summary>
public class BannerParser
{
    private const RegexOptions Options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled;

    /// <summary>Une règle : un motif à chercher dans la bannière. Le groupe nommé « v » capture la version.</summary>
    private sealed record Rule(Product Product, Regex Pattern, Func<Service, bool>? AppliesTo = null, bool ProtocolOnly = false);

    private static bool IsHttp(Service s) =>
        s.Name is "http" or "https" or "http-alt" or "https-alt" or "ipp" or "http-proxy"
        || s.Port is 80 or 443 or 631 or 8000 or 8008 or 8080 or 8081 or 8180 or 8443 or 8888 or 9443;

    private static bool IsMySql(Service s) => s.Port == 3306 || s.Name == "mysql";
    private static bool IsDns(Service s) => s.Port == 53 || s.Name == "dns";

    private static Rule R(Product p, string pattern, Func<Service, bool>? appliesTo = null, bool protocolOnly = false) =>
        new(p, new Regex(pattern, Options), appliesTo, protocolOnly);

    /// <summary>L'ordre compte : les règles précises avant les règles générales.</summary>
    private static readonly Rule[] Rules =
    {
        // --- FTP --------------------------------------------------------------------------------
        R(ProductCatalog.Vsftpd, @"\bvsFTPd\b(?: (?<v>\d+(?:\.\d+)+))?"),                          // 220 (vsFTPd 2.3.4)
        R(ProductCatalog.ProFtpd, @"\bProFTPD\b(?: (?<v>\d+\.\d+\.\d+(?:[a-z]+\d*)?)\b)?"),         // 220 ProFTPD 1.3.1 Server (Debian)
        R(ProductCatalog.PureFtpd, @"\bPure-?FTPd\b"),
        R(ProductCatalog.FileZillaServer, @"\bFileZilla Server\b(?: version)?(?: (?<v>\d+(?:\.\d+)+))?"),
        R(ProductCatalog.MicrosoftFtp, @"\bMicrosoft FTP Service\b"),
        R(ProductCatalog.WuFtpd, @"\bwu-(?<v>\d+\.\d+\.\d+)"),
        R(ProductCatalog.ServU, @"\bServ-U FTP Server\b(?: v(?<v>\d+(?:\.\d+)+))?"),

        // --- SSH (la bannière commence toujours par « SSH-<protocole>-<logiciel> ») -------------
        R(ProductCatalog.OpenSsh, @"^SSH-[\d.]+-OpenSSH_for_Windows_(?<v>\d+\.\d+(?:p\d+)?)"),    // SSH-2.0-OpenSSH_for_Windows_8.1
        R(ProductCatalog.OpenSsh, @"^SSH-[\d.]+-OpenSSH[_-](?<v>\d+\.\d+(?:\.\d+)?(?:p\d+)?)"),   // SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10
        R(ProductCatalog.Dropbear, @"^SSH-[\d.]+-dropbear(?:_(?<v>\d{4}\.\d+(?:\.\d+)?))?"),      // SSH-2.0-dropbear_2019.78
        R(ProductCatalog.LibSsh, @"^SSH-[\d.]+-libssh[_-](?<v>\d+\.\d+(?:\.\d+)?)"),             // SSH-2.0-libssh_0.8.1

        // --- Web : valeur de l'en-tête « Server » ------------------------------------------------
        R(ProductCatalog.Tomcat, @"^Apache-Coyote\b", IsHttp),                                    // Apache-Coyote/1.1 (connecteur, pas la version de Tomcat)
        R(ProductCatalog.Tomcat, @"^Apache Tomcat(?:/(?<v>\d+\.\d+\.\d+))?", IsHttp),
        R(ProductCatalog.ApacheHttpd, @"^Apache(?:/(?<v>\d+\.\d+\.\d+))?(?=$|[\s(/])", IsHttp),  // Apache/2.2.8 (Ubuntu) DAV/2
        R(ProductCatalog.Nginx, @"^nginx(?:/(?<v>\d+\.\d+\.\d+))?", IsHttp),                      // nginx/1.18.0 (Ubuntu), nginx
        R(ProductCatalog.Iis, @"^Microsoft-IIS(?:/(?<v>\d+\.\d+))?", IsHttp),                     // Microsoft-IIS/10.0
        R(ProductCatalog.HttpApi, @"^Microsoft-HTTPAPI(?:/(?<v>\d+\.\d+))?", IsHttp),
        R(ProductCatalog.Lighttpd, @"^lighttpd(?:/(?<v>\d+\.\d+\.\d+))?", IsHttp),
        R(ProductCatalog.Jetty, @"^Jetty(?:\((?<v>\d+\.\d+\.\d+))?", IsHttp),                     // Jetty(9.4.43.v20210629)
        R(ProductCatalog.Werkzeug, @"^Werkzeug(?:/(?<v>\d+\.\d+\.\d+))?", IsHttp),
        R(ProductCatalog.Python, @"^(?:SimpleHTTP|BaseHTTP)/[\d.]+ Python/(?<v>\d+\.\d+\.\d+)", IsHttp),
        R(ProductCatalog.Gunicorn, @"^gunicorn(?:/(?<v>\d+\.\d+\.\d+))?", IsHttp),
        R(ProductCatalog.Cups, @"^CUPS(?:/(?<v>\d+\.\d+(?:\.\d+)?))?", IsHttp),                   // CUPS/2.4 IPP/2.1
        R(ProductCatalog.Squid, @"^squid(?:/(?<v>\d+\.\d+(?:\.\d+)?))?", IsHttp),
        R(ProductCatalog.MiniHttpd, @"^mini_httpd(?:/(?<v>\d+\.\d+))?", IsHttp),
        R(ProductCatalog.Thttpd, @"^thttpd(?:/(?<v>\d+\.\d+[a-z]?))?", IsHttp),
        R(ProductCatalog.Php, @"^PHP(?:/(?<v>\d+\.\d+\.\d+))?", IsHttp),                          // X-Powered-By: PHP/7.4.3 (pas d'en-tête Server)

        // --- Messagerie ----------------------------------------------------------------------------
        R(ProductCatalog.Postfix, @"\bESMTP Postfix\b"),                                          // 220 host ESMTP Postfix (Ubuntu)
        R(ProductCatalog.Exim, @"\bExim\b(?: (?<v>\d+\.\d+(?:\.\d+)?))?"),
        R(ProductCatalog.Sendmail, @"\bSendmail\b(?: (?<v>\d+\.\d+\.\d+))?"),
        R(ProductCatalog.MicrosoftSmtp, @"\bMicrosoft ESMTP MAIL Service\b"),
        R(ProductCatalog.OpenSmtpd, @"\bOpenSMTPD\b"),
        R(ProductCatalog.Dovecot, @"\bDovecot\b"),
        R(ProductCatalog.Courier, @"\bCourier-(?:IMAP|POP3)\b"),
        R(ProductCatalog.Cyrus, @"\bCyrus (?:IMAP|POP3)\d?\b(?: v(?<v>\d+\.\d+\.\d+))?"),

        // --- Bases de données (le scanner renvoie la version brute envoyée par le serveur) --------
        R(ProductCatalog.MariaDb, @"^(?:5\.5\.5-)?(?<v>\d+\.\d+\.\d+)-MariaDB", IsMySql),        // 5.5.5-10.3.39-MariaDB-0+deb10u1
        R(ProductCatalog.MySql, @"^(?<v>\d+\.\d+\.\d+[a-z]?)", IsMySql),                         // 5.0.51a-3ubuntu5

        // --- DNS (réponse à la question « version.bind ») ----------------------------------------
        R(ProductCatalog.Dnsmasq, @"^dnsmasq-(?<v>\d+\.\d+(?:\.\d+)?)", IsDns),
        R(ProductCatalog.Unbound, @"^unbound(?: (?<v>\d+\.\d+\.\d+))?", IsDns),
        R(ProductCatalog.PowerDnsRecursor, @"^PowerDNS Recursor (?<v>\d+\.\d+\.\d+)", IsDns),
        R(ProductCatalog.MicrosoftDns, @"^Microsoft DNS(?: (?<v>\d+\.\d+\.\d+))?", IsDns),
        R(ProductCatalog.Bind, @"^(?:BIND )?(?<v>9\.\d+\.\d+(?:-[PS]\d+)?)", IsDns),             // 9.4.2, 9.11.5-P4-5.1+deb10u5-Debian
        R(ProductCatalog.DnsServer, @".", IsDns),                                                 // « none », « version.bind refusé » : version masquée

        // --- Partage de fichiers et bureau à distance --------------------------------------------
        R(ProductCatalog.Samba, @"\bSamba\b(?: (?<v>\d+\.\d+\.\d+[a-z]?))?"),                    // Samba 3.0.20-Debian (Unix)
        R(ProductCatalog.WindowsSmb, @"\((?<v>Windows [^()]+)\)$", s => s.Port is 139 or 445),     // Windows Server 2003 5.2 (Windows Server 2003 3790 Service Pack 2)
        R(ProductCatalog.Vnc, @"^RFB \d{3}\.\d{3}", protocolOnly: true),                          // RFB 003.003 : version du protocole, pas du logiciel

        // --- Bases clé-valeur (réponse aux commandes INFO / version) ------------------------------
        R(ProductCatalog.Redis, @"^Redis(?: (?<v>\d+\.\d+\.\d+))?", s => s.Port == 6379 || s.Name == "redis"),
        R(ProductCatalog.Memcached, @"^memcached(?: (?<v>\d+\.\d+\.\d+))?", s => s.Port == 11211 || s.Name == "memcached"),
    };

    // En dernier recours, pour le web (en-tête Server) : « Produit/Version », sinon « Produit » seul (version masquée).
    private static readonly Regex GenericHttpVersioned = new(@"^(?<p>[A-Za-z][\w.\- ]{0,40}?)/(?<v>\d+(?:\.\d+)*[a-z]?\d*)(?=$|[\s;(,])", Options);
    private static readonly Regex GenericHttpName = new(@"^(?<p>[A-Za-z][^;(,/]{0,40})", Options);

    // Et pour SSH : « SSH-2.0-Logiciel_Version ».
    private static readonly Regex GenericSsh = new(@"^SSH-[\d.]+-(?<p>[A-Za-z][\w.\-]*?)(?:[_-](?<v>\d+(?:\.\d+)+\w*))?(?=$|\s)", Options);

    /// <summary>Remplit service.VersionState, service.Product et service.Version à partir de service.RawBanner.</summary>
    public void Identify(Service service)
    {
        service.Product = null;
        service.Version = null;
        service.VersionState = InfoState.Undetermined;

        var banner = service.RawBanner?.Trim();
        if (string.IsNullOrEmpty(banner)) return; // rien reçu : limite de l'outil, on n'en conclut rien

        foreach (var rule in Rules)
        {
            if (rule.AppliesTo != null && !rule.AppliesTo(service)) continue;
            var m = rule.Pattern.Match(banner);
            if (!m.Success) continue;

            service.Product = rule.Product.Name;
            if (rule.ProtocolOnly) return; // protocole reconnu, mais il n'annonce jamais la version du logiciel

            var version = m.Groups["v"];
            if (version.Success && version.Length > 0)
            {
                service.Version = version.Value;
                service.VersionState = InfoState.Identified;
            }
            else
            {
                service.VersionState = InfoState.Hidden;
            }
            return;
        }

        // Logiciel absent de nos règles : on sait le lire, mais pas le chercher dans la NVD.
        var generic = banner.StartsWith("SSH-", StringComparison.Ordinal) ? GenericSsh.Match(banner)
            : IsHttp(service) ? (GenericHttpVersioned.Match(banner) is { Success: true } versioned ? versioned : GenericHttpName.Match(banner))
            : Match.Empty;
        if (!generic.Success) return;

        service.Product = generic.Groups["p"].Value.Trim();
        if (generic.Groups["v"].Success && generic.Groups["v"].Length > 0)
        {
            service.Version = generic.Groups["v"].Value;
            service.VersionState = InfoState.Identified;
        }
        else
        {
            service.VersionState = InfoState.Hidden;
        }
    }
}
