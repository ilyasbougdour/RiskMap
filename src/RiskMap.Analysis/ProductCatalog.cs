using System.Text;
using System.Text.RegularExpressions;

namespace RiskMap.Analysis;

/// <summary>
/// Un logiciel connu : le nom affiché, et ses identifiants dans la base NVD (« fournisseur:produit » du CPE).
/// Certains logiciels ont plusieurs identifiants (ex. MySQL : « oracle:mysql » pour les CVE récentes,
/// « mysql:mysql » pour les anciennes) : on interroge les deux et on fusionne.
/// </summary>
/// <param name="Name">Nom affiché, ex. « Apache httpd ».</param>
/// <param name="Cpes">Paires « fournisseur:produit » de la NVD. Vide = logiciel reconnu mais pas recherché dans la NVD.</param>
/// <param name="VersionSplit">
/// Découpe la version en « version » + « update » comme le fait la NVD. Ex. OpenSSH « 8.9p1 » → « 8.9 » et « p1 ».
/// Groupes nommés : v (version) et u (update, facultatif).
/// </param>
public sealed record Product(string Name, string[] Cpes, Regex? VersionSplit = null)
{
    public bool IsListed => Cpes.Length > 0;
}

/// <summary>Table de correspondance entre les logiciels reconnus et les identifiants de la NVD.</summary>
public static class ProductCatalog
{
    private const RegexOptions Options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled;

    // --- FTP ---
    public static readonly Product Vsftpd = new("vsftpd", new[] { "vsftpd_project:vsftpd", "beasts:vsftpd" });
    public static readonly Product ProFtpd = new("ProFTPD", new[] { "proftpd:proftpd" },
        new Regex(@"^(?<v>\d+\.\d+\.\d+)(?<u>[a-z]+\d*)?$", Options));
    public static readonly Product PureFtpd = new("Pure-FTPd", new[] { "pureftpd:pure-ftpd" });
    public static readonly Product FileZillaServer = new("FileZilla Server", new[] { "filezilla-project:filezilla_server" });
    public static readonly Product MicrosoftFtp = new("Microsoft FTP (IIS)", Array.Empty<string>());
    public static readonly Product WuFtpd = new("wu-ftpd", new[] { "washington_university:wu-ftpd" });
    public static readonly Product ServU = new("Serv-U", new[] { "solarwinds:serv-u" });

    // --- SSH ---
    public static readonly Product OpenSsh = new("OpenSSH", new[] { "openbsd:openssh" },
        new Regex(@"^(?<v>\d+\.\d+(?:\.\d+)?)(?<u>p\d+)?$", Options));
    public static readonly Product Dropbear = new("Dropbear SSH", new[] { "dropbear_ssh_project:dropbear_ssh" });
    public static readonly Product LibSsh = new("libssh", new[] { "libssh:libssh" });

    // --- Web ---
    public static readonly Product ApacheHttpd = new("Apache httpd", new[] { "apache:http_server" });
    public static readonly Product Tomcat = new("Apache Tomcat", new[] { "apache:tomcat" });
    public static readonly Product Nginx = new("nginx", new[] { "f5:nginx", "nginx:nginx" });
    public static readonly Product Iis = new("Microsoft IIS", new[] { "microsoft:internet_information_services", "microsoft:iis" });
    public static readonly Product HttpApi = new("Microsoft HTTPAPI", Array.Empty<string>());
    public static readonly Product Lighttpd = new("lighttpd", new[] { "lighttpd:lighttpd" });
    public static readonly Product Jetty = new("Jetty", new[] { "eclipse:jetty" });
    public static readonly Product Werkzeug = new("Werkzeug", new[] { "palletsprojects:werkzeug" });
    public static readonly Product Python = new("Python", new[] { "python:python" });
    public static readonly Product Gunicorn = new("gunicorn", new[] { "gunicorn:gunicorn" });
    public static readonly Product Cups = new("CUPS", new[] { "openprinting:cups", "apple:cups" });
    public static readonly Product Squid = new("Squid", new[] { "squid-cache:squid" });
    public static readonly Product MiniHttpd = new("mini_httpd", new[] { "acme:mini_httpd" });
    public static readonly Product Thttpd = new("thttpd", new[] { "acme:thttpd" });

    // --- Messagerie ---
    public static readonly Product Postfix = new("Postfix", new[] { "postfix:postfix" });
    public static readonly Product Exim = new("Exim", new[] { "exim:exim" });
    public static readonly Product Sendmail = new("Sendmail", new[] { "sendmail:sendmail" });
    public static readonly Product MicrosoftSmtp = new("Microsoft SMTP", Array.Empty<string>());
    public static readonly Product OpenSmtpd = new("OpenSMTPD", new[] { "openbsd:opensmtpd" });
    public static readonly Product Dovecot = new("Dovecot", new[] { "dovecot:dovecot" });
    public static readonly Product Courier = new("Courier Mail Server", Array.Empty<string>());
    public static readonly Product Cyrus = new("Cyrus IMAP", new[] { "cmu:cyrus_imap_server" });

    // --- Bases de données ---
    public static readonly Product MySql = new("MySQL", new[] { "oracle:mysql", "mysql:mysql" });
    public static readonly Product MariaDb = new("MariaDB", new[] { "mariadb:mariadb" });

    // --- DNS ---
    public static readonly Product Bind = new("ISC BIND", new[] { "isc:bind" },
        new Regex(@"^(?<v>\d+\.\d+\.\d+)(?:-(?<u>[pPsS]\d+))?", Options));
    public static readonly Product Dnsmasq = new("dnsmasq", new[] { "thekelleys:dnsmasq" });
    public static readonly Product Unbound = new("Unbound", new[] { "nlnetlabs:unbound" });
    public static readonly Product PowerDnsRecursor = new("PowerDNS Recursor", new[] { "powerdns:recursor" });
    public static readonly Product MicrosoftDns = new("Microsoft DNS", Array.Empty<string>());
    public static readonly Product DnsServer = new("Serveur DNS", Array.Empty<string>());

    // --- Partage de fichiers, accès à distance ---
    public static readonly Product Samba = new("Samba", new[] { "samba:samba" });
    public static readonly Product WindowsSmb = new("Windows (partage SMB)", Array.Empty<string>());
    public static readonly Product Vnc = new("VNC", Array.Empty<string>());

    // --- Divers ---
    public static readonly Product Php = new("PHP", new[] { "php:php" });
    public static readonly Product Redis = new("Redis", new[] { "redis:redis" });
    public static readonly Product Memcached = new("Memcached", new[] { "memcached:memcached" });

    private static readonly Dictionary<string, Product> ByName = typeof(ProductCatalog)
        .GetFields(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static)
        .Where(f => f.FieldType == typeof(Product))
        .Select(f => (Product)f.GetValue(null)!)
        .ToDictionary(p => p.Name, StringComparer.OrdinalIgnoreCase);

    /// <summary>Retrouve un logiciel par son nom affiché (ex. dans un résultat JSON enregistré).</summary>
    public static Product? Find(string? name) =>
        name != null && ByName.TryGetValue(name, out var product) ? product : null;

    /// <summary>
    /// Construit les noms CPE 2.3 à interroger pour ce logiciel et cette version.
    /// Ex. (OpenSSH, « 8.9p1 ») → « cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:* ».
    /// Liste vide si le logiciel n'est pas dans la table.
    /// </summary>
    public static List<string> CpesFor(string? productName, string? version)
    {
        var product = Find(productName);
        if (product == null || !product.IsListed || string.IsNullOrWhiteSpace(version))
            return new List<string>();

        var (v, update) = Split(product, version.Trim());
        return product.Cpes
            .Select(vendorProduct => $"cpe:2.3:a:{vendorProduct}:{Escape(v)}:{(update == null ? "*" : Escape(update))}:*:*:*:*:*:*")
            .ToList();
    }

    private static (string Version, string? Update) Split(Product product, string version)
    {
        var m = product.VersionSplit?.Match(version);
        if (m is { Success: true })
        {
            var update = m.Groups["u"].Success && m.Groups["u"].Length > 0 ? m.Groups["u"].Value.ToLowerInvariant() : null;
            return (m.Groups["v"].Value, update);
        }
        return (version, null);
    }

    /// <summary>Échappe les caractères spéciaux d'un champ CPE 2.3 (tout sauf lettres, chiffres, « . », « _ » et « - »).</summary>
    private static string Escape(string value)
    {
        var sb = new StringBuilder(value.Length);
        foreach (var c in value)
        {
            if (char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-') sb.Append(char.ToLowerInvariant(c));
            else if (c > ' ' && c < 127) sb.Append('\\').Append(c);
        }
        return sb.ToString();
    }
}
