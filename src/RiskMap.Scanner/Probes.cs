using System.Net.Sockets;
using System.Text;

namespace RiskMap.Scanner;

/// <summary>
/// Module Scanner — DNS : demande au serveur sa version avec la question spéciale « version.bind »
/// (type TXT, classe CHAOS), comme « dig version.bind CH TXT ». BIND, dnsmasq, Unbound et PowerDNS y répondent.
/// </summary>
internal static class DnsVersionProbe
{
    /// <summary>Texte renvoyé quand le serveur refuse de répondre : un choix de l'administrateur (version masquée).</summary>
    public const string Refused = "version.bind refusé";

    private static readonly byte[] Query =
    {
        0x00, 0x1E,                         // TCP : longueur du message DNS (30 octets)
        0x52, 0x4D,                         // identifiant
        0x00, 0x00,                         // requête standard, sans récursion
        0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 1 question, 0 réponse
        0x07, (byte)'v', (byte)'e', (byte)'r', (byte)'s', (byte)'i', (byte)'o', (byte)'n',
        0x04, (byte)'b', (byte)'i', (byte)'n', (byte)'d', 0x00,
        0x00, 0x10,                         // type TXT
        0x00, 0x03,                         // classe CHAOS
    };

    public static async Task<string?> ReadAsync(NetworkStream stream, CancellationToken timeout, CancellationToken ct)
    {
        await stream.WriteAsync(Query, timeout);
        var data = await BannerGrabber.ReadUntilAsync(stream, d => d.Count >= 2 && d.Count >= 2 + (d[0] << 8 | d[1]), timeout, ct);
        return Parse(data.ToArray());
    }

    /// <summary>Lit la réponse (avec ses 2 octets de longueur TCP). Null si elle est absente ou illisible.</summary>
    internal static string? Parse(byte[] tcpMessage)
    {
        try
        {
            if (tcpMessage.Length < 2 + 12) return null;
            var m = tcpMessage.AsSpan(2);
            var rcode = m[3] & 0x0F;
            if (rcode == 5) return Refused;               // REFUSED
            var questions = m[4] << 8 | m[5];
            var answers = m[6] << 8 | m[7];
            if (rcode != 0 || answers == 0) return null;

            var pos = 12;
            for (var i = 0; i < questions; i++) pos = SkipName(m, pos) + 4;

            var texts = new List<string>();
            for (var i = 0; i < answers && pos < m.Length; i++)
            {
                pos = SkipName(m, pos);
                var type = m[pos] << 8 | m[pos + 1];
                var length = m[pos + 8] << 8 | m[pos + 9];
                pos += 10;
                if (type == 16) // TXT : suite de chaînes précédées de leur longueur
                {
                    for (var p = pos; p < pos + length;)
                    {
                        var n = m[p];
                        texts.Add(Encoding.ASCII.GetString(m.Slice(p + 1, n)));
                        p += 1 + n;
                    }
                }
                pos += length;
            }
            var text = string.Concat(texts).Trim();
            return text.Length == 0 ? null : BannerGrabber.Clean(text);
        }
        catch (Exception ex) when (ex is IndexOutOfRangeException or ArgumentOutOfRangeException)
        {
            return null; // réponse tronquée ou malformée
        }
    }

    /// <summary>Saute un nom DNS (suite de labels, ou pointeur de compression de 2 octets).</summary>
    private static int SkipName(ReadOnlySpan<byte> m, int pos)
    {
        while (true)
        {
            var len = m[pos];
            if (len == 0) return pos + 1;
            if ((len & 0xC0) == 0xC0) return pos + 2;
            pos += 1 + len;
        }
    }
}

/// <summary>
/// Module Scanner — SMB (port 445) : ouvre une session anonyme en SMB1, comme « smbclient -N » ou le script
/// smb-os-discovery de nmap. Le serveur y donne son nom de logiciel et son système, ex.
/// « Samba 3.0.20-Debian (Unix) » ou « Windows Server 2003 5.2 (Windows Server 2003 3790 Service Pack 2) ».
/// Les Windows récents ont désactivé SMB1 : ils ne répondent pas, et la bannière reste vide (non déterminée).
/// </summary>
internal static class SmbProbe
{
    private const ushort Flags2 = 0x4001; // noms longs + codes d'erreur NT, sans Unicode ni sécurité étendue

    public static async Task<string?> ReadAsync(NetworkStream stream, CancellationToken timeout, CancellationToken ct)
    {
        await stream.WriteAsync(Negotiate(), timeout);
        var negotiate = await ReadMessageAsync(stream, timeout, ct);
        if (!IsSmb1(negotiate, 0x72)) return null;
        var wordCount = negotiate![36];
        if (wordCount == 0 || (negotiate[37] | negotiate[38] << 8) == 0xFFFF) return null; // aucun dialecte commun

        await stream.WriteAsync(SessionSetup(), timeout);
        var setup = await ReadMessageAsync(stream, timeout, ct);
        return IsSmb1(setup, 0x73) ? ParseNativeStrings(setup!) : null;
    }

    private static async Task<byte[]?> ReadMessageAsync(NetworkStream stream, CancellationToken timeout, CancellationToken ct)
    {
        // En-tête NetBIOS : 1 octet de type, puis la longueur sur 3 octets.
        var data = await BannerGrabber.ReadUntilAsync(stream,
            d => d.Count >= 4 && d.Count >= 4 + ((d[1] & 1) << 16 | d[2] << 8 | d[3]), timeout, ct);
        return data.Count >= 4 + 33 ? data.ToArray() : null;
    }

    private static bool IsSmb1(byte[]? m, byte command) =>
        m != null && m[4] == 0xFF && m[5] == (byte)'S' && m[6] == (byte)'M' && m[7] == (byte)'B' && m[8] == command;

    private static byte[] Header(byte command, ushort mid)
    {
        var h = new byte[32];
        h[0] = 0xFF; h[1] = (byte)'S'; h[2] = (byte)'M'; h[3] = (byte)'B';
        h[4] = command;
        h[9] = 0x18;                                   // chemins insensibles à la casse
        h[10] = (byte)(Flags2 & 0xFF); h[11] = (byte)(Flags2 >> 8);
        h[26] = 0x2F; h[27] = 0x4B;                    // numéro de processus (arbitraire)
        h[30] = (byte)mid;
        return h;
    }

    private static byte[] Negotiate()
    {
        var dialects = Encoding.ASCII.GetBytes("\u0002NT LM 0.12\0");
        var body = new List<byte>(Header(0x72, 1)) { 0x00 };         // aucun paramètre
        body.AddRange(BitConverter.GetBytes((ushort)dialects.Length));
        body.AddRange(dialects);
        return WithNetBiosHeader(body);
    }

    private static byte[] SessionSetup()
    {
        var parameters = new byte[]
        {
            0xFF, 0x00, 0x00, 0x00,                    // pas de commande enchaînée
            0x04, 0x11,                                // taille de tampon maximum
            0x02, 0x00,                                // requêtes simultanées
            0x01, 0x00,                                // numéro de circuit
            0x00, 0x00, 0x00, 0x00,                    // clé de session
            0x01, 0x00,                                // mot de passe : 1 octet nul (session anonyme)
            0x00, 0x00,                                // mot de passe Unicode : vide
            0x00, 0x00, 0x00, 0x00,                    // réservé
            0x50, 0x00, 0x00, 0x00,                    // capacités : NT SMBs + codes d'erreur NT
        };
        var data = Encoding.ASCII.GetBytes("\0\0\0RiskMap\0RiskMap\0"); // mot de passe, compte, domaine, système, logiciel

        var body = new List<byte>(Header(0x73, 2)) { (byte)(parameters.Length / 2) };
        body.AddRange(parameters);
        body.AddRange(BitConverter.GetBytes((ushort)data.Length));
        body.AddRange(data);
        return WithNetBiosHeader(body);
    }

    private static byte[] WithNetBiosHeader(List<byte> smb)
    {
        var message = new byte[4 + smb.Count];
        message[2] = (byte)(smb.Count >> 8);
        message[3] = (byte)smb.Count;
        smb.CopyTo(message, 4);
        return message;
    }

    /// <summary>Lit « NativeOS » et « NativeLanMan » dans la réponse à l'ouverture de session.</summary>
    internal static string? ParseNativeStrings(byte[] m)
    {
        const int smb = 4;
        var status = BitConverter.ToUInt32(m, smb + 5);
        if (status != 0) return null; // session anonyme refusée : pas d'information

        var unicode = (m[smb + 11] & 0x80) != 0;
        var wordCount = m[smb + 32];
        var pos = smb + 33 + wordCount * 2;
        if (pos + 2 > m.Length) return null;
        var byteCount = m[pos] | m[pos + 1] << 8;
        pos += 2;
        var end = Math.Min(m.Length, pos + byteCount);
        if (unicode && (pos - smb) % 2 == 1) pos++; // les chaînes Unicode sont alignées sur 2 octets

        var strings = new List<string>();
        while (pos < end && strings.Count < 2)
        {
            int start = pos;
            if (unicode)
            {
                while (pos + 1 < end && (m[pos] != 0 || m[pos + 1] != 0)) pos += 2;
                strings.Add(Encoding.Unicode.GetString(m, start, pos - start));
                pos += 2;
            }
            else
            {
                while (pos < end && m[pos] != 0) pos++;
                strings.Add(Encoding.Latin1.GetString(m, start, pos - start));
                pos++;
            }
        }

        var nativeOs = strings.ElementAtOrDefault(0)?.Trim();
        var lanMan = strings.ElementAtOrDefault(1)?.Trim();
        var banner = (string.IsNullOrEmpty(lanMan), string.IsNullOrEmpty(nativeOs)) switch
        {
            (false, false) => $"{lanMan} ({nativeOs})",
            (false, true) => lanMan,
            (true, false) => nativeOs,
            _ => null,
        };
        return banner == null ? null : BannerGrabber.Clean(banner);
    }
}
