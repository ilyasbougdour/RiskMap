# RiskMap

Inventaire, cartographie réseau et analyse de vulnérabilités assistée par IA.
Projet final C# — .NET 8, interface WPF, Windows.

![Tableau de bord après un scan réel du laboratoire](docs/apercu-tableau-de-bord.png)

RiskMap scanne un réseau local, trouve les machines actives, leur système d'exploitation probable, les services
qu'elles exposent et leur version. Il recherche ensuite les vulnérabilités connues (CVE) de ces versions dans la base
publique NVD, calcule un niveau de risque par machine et affiche le résultat sur une carte du réseau. Une IA rédige
enfin une synthèse en langage clair : ce qui a été trouvé, pourquoi c'est risqué et quoi corriger en priorité.

Exemple de rapport produit sur le laboratoire : [docs/exemple-rapport.html](docs/exemple-rapport.html)
(à télécharger puis ouvrir dans un navigateur).

## Fonctionnement en 6 étapes

| Étape | Ce que fait RiskMap |
|---|---|
| 1. Découverte | Ping de toutes les adresses du réseau, en parallèle. Les machines qui bloquent le ping (pare-feu Windows) sont retrouvées par ARP sur le réseau local. Adresse MAC, fabricant (registre OUI de l'IEEE), nom d'hôte. |
| 2. Scan des services | 52 ports TCP testés en parallèle (tous ceux du fichier de règles + les services courants). |
| 3. Versions et système | Lecture des bannières (FTP, SSH, SMTP, HTTP/HTTPS, Telnet, MySQL...) et petites requêtes qui font annoncer la version : `version.bind` (DNS), session SMB anonyme (Samba), Redis, Memcached. Système d'exploitation estimé en croisant TTL, bannières, combinaisons de ports et fabricant, avec un niveau de confiance. |
| 4. CVE | Recherche dans la NVD par identifiant CPE (la NVD gère les plages de versions), cache local, fonctionnement hors ligne. Les CVE activement exploitées (catalogue CISA KEV) sont signalées. |
| 5. Risque | Règles de ports (fichier modifiable) + points selon la gravité CVSS de la CVE la plus grave de chaque service. Niveau faible / moyen / élevé / critique. |
| 6. Rapport, carte, IA | Tableau de bord, carte, détail par machine, synthèse IA par machine et pour tout le réseau, rapport HTML imprimable. |

Chaque information a l'un de ces trois états, affiché tel quel :

- **Identifiée** : le logiciel et sa version sont connus, les CVE sont recherchées.
- **Masquée** : le service répond mais cache sa version. Bonne pratique, signalée comme telle, mais le risque reste
  **inconnu**, pas faible.
- **Non déterminée** : l'outil n'a pas pu lire l'information (délai dépassé, protocole muet). Cela ne dit rien sur la machine.

Une machine est toujours dite **potentiellement vulnérable** : un système peut corriger une faille sans changer de
numéro de version (paquets Debian ou Ubuntu par exemple).

## Démarrage rapide

**Sans rien compiler** : le programme d'installation `RiskMap-Setup.exe` (Windows 10 ou 11, 64 bits) installe une
version autonome de RiskMap, qui embarque .NET 8 : rien d'autre à installer, et aucun droit d'administrateur n'est
nécessaire. Il se reconstruit avec [Inno Setup 6](https://jrsoftware.org/isinfo.php), depuis la racine du dépôt :

```
dotnet publish src/RiskMap.App/RiskMap.App.csproj -c Release -r win-x64 --self-contained true
ISCC.exe installer\RiskMap.iss
```

Le résultat est `installer\Output\RiskMap-Setup.exe`.

**Depuis le code source** : prérequis Windows 10 ou 11 et le [SDK .NET 8](https://dotnet.microsoft.com/download/dotnet/8.0) (ou plus récent).
Visual Studio 2022 (charge « Développement .NET Desktop ») est facultatif.

```
dotnet run --project src/RiskMap.App
```

Ou ouvrir `RiskMap.sln` dans Visual Studio, choisir `RiskMap.App` comme projet de démarrage, puis F5.

1. **Sans réseau** : cocher « Mode démo », puis « Lancer le scan ». Un réseau d'exemple s'affiche (Windows,
   Metasploitable, serveur web, imprimante).
2. **Scan réel** : choisir le réseau du laboratoire dans la liste (les réseaux de l'ordinateur sont proposés), par
   exemple `192.168.56.0/24`, puis « Lancer le scan » et confirmer l'autorisation.
3. Consulter le tableau de bord, la carte (clic sur une machine = détail) et le journal, puis **Exporter le rapport**
   (HTML, imprimable en PDF depuis le navigateur). **Enregistrer** garde le résultat en JSON pour le rouvrir plus tard.

| Carte du réseau | Détail d'une machine |
|---|---|
| ![Carte](docs/apercu-carte.png) | ![Détail](docs/apercu-detail.png) |

Le laboratoire de démonstration (Metasploitable 2 sur un réseau isolé) est décrit dans [docs/LABO.md](docs/LABO.md).

## Paramètres

Bouton **Paramètres…** (en haut à droite). Ils sont enregistrés dans `%APPDATA%\RiskMap\settings.json`, jamais dans le
dépôt, et sont partagés par l'application et l'outil en ligne de commande. Les clés d'API sont chiffrées pour
l'utilisateur Windows (DPAPI) ; les variables d'environnement `RISKMAP_API_KEY` et `NVD_API_KEY` ont priorité.

### Intelligence artificielle

![Paramètres de l'IA](docs/apercu-parametres.png)

| Mode | Où vont les données |
|---|---|
| IA locale (recommandé) | Modèle sur l'ordinateur (Ollama, LM Studio...). L'inventaire ne quitte pas la machine. |
| IA locale, puis en ligne en secours | Local en priorité ; si le modèle local ne répond pas, l'API en ligne prend le relais. |
| IA en ligne | Toute API **compatible OpenAI** (Google Gemini, OpenAI, Mistral, Groq, OpenRouter, DeepSeek...). L'inventaire est envoyé au service. |
| Pas d'IA | Synthèse automatique rédigée par des règles, clairement présentée comme telle. |

- Les deux modes sont deux implémentations d'une même interface, `ISummaryProvider` (`LocalSummaryProvider`,
  `ApiSummaryProvider`, et `FallbackSummaryProvider` qui les enchaîne). Le reste du programme ne sait pas laquelle est utilisée.
- Choisir un **fournisseur** remplit l'adresse et un modèle conseillé ; le bouton **Tester** mesure le temps de réponse.
- Avec une IA en ligne, RiskMap **prévient avant le scan** (nom du service), affiche un **badge orange** en permanence et
  l'indique dans le tableau de bord et le rapport.
- **Aucune CVE inventée** : l'IA ne reçoit que les CVE trouvées dans la NVD, et toute CVE qu'elle citerait en plus est
  retirée du texte avant affichage (`SummaryGuard`). Les consignes reprennent les règles du projet : masqué n'est pas sûr,
  non déterminé ne dit rien, « potentiellement vulnérable ».
- Si l'IA ne répond pas (serveur arrêté, clé refusée, quota), le scan continue : une synthèse automatique est rédigée à la
  place et la raison est indiquée.

Modèle local avec Ollama : installer [Ollama](https://ollama.com), puis `ollama pull llama3.2`. Sans carte graphique, une
synthèse peut prendre une minute par machine.

### Vulnérabilités (NVD)

- Sans clé : 5 requêtes par 30 secondes ; avec une [clé gratuite](https://nvd.nist.gov/developers/request-an-api-key) : 50.
- Les réponses sont gardées dans `%LOCALAPPDATA%\RiskMap\cache\nvd` (7 jours par défaut) : les scans suivants sont
  instantanés et l'outil reste utilisable **sans connexion** pour les versions déjà vues. Si la NVD ne répond pas, la
  réponse en cache est utilisée même expirée ; sinon le service est marqué « recherche impossible » (jamais « aucune CVE »).
- Mode hors ligne : seulement le cache.

### Scan

Délais du ping, de connexion et d'attente des bannières, recherche ARP, ports supplémentaires. L'attente des bannières est
longue exprès (25 s) : sur un labo sans serveur DNS, Telnet, SMTP, MySQL ou ProFTPD cherchent le nom du client avant de
saluer et ne répondent qu'après 10 à 20 secondes. Les services qui répondent vite n'attendent pas.

## Comment le score est calculé

```
score = points des ports ouverts + points de la CVE la plus grave de chaque service
```

- **Ports** : fichier [`rules/port-rules.json`](rules/port-rules.json), modifiable sans toucher au code (36 règles, avec la
  raison et le correctif conseillé). Ex. Telnet 23 : +30, SMB 445 : +25, FTP 21 : +20, SSH 22 : 0.
- **CVE** : critique (CVSS 9 à 10) +40, élevée (7 à 8,9) +25, moyenne (4 à 6,9) +10. Par service, seule la CVE la plus
  grave compte : Apache 2.2.8 en a plus de 100, les additionner ferait exploser le score sans rien dire de plus (une mise à
  jour les corrige toutes). Les autres sont citées dans le détail.
- **Niveaux** : moyen à partir de 20, élevé à partir de 40, critique à partir de 70.
- Les versions masquées ou non déterminées n'ajoutent pas de points mais sont listées : « risque réel inconnu ».

Exemple du cahier des charges : port 23 ouvert (+30) et serveur web touché par une CVE élevée (+25) = **55 points,
risque élevé** (vérifié par un test automatique).

Le détail de chaque score est affiché dans l'application (« Calcul du score ») et dans le rapport.

## Ligne de commande

`RiskMap.Cli` lance une étape seule (pour tester un module) ou tout le pipeline, avec les mêmes paramètres que l'application.

```
dotnet run --project src/RiskMap.Cli -- run 192.168.56.0/24 --out resultat.json --html rapport.html
dotnet run --project src/RiskMap.Cli -- run --demo --html demo.html
dotnet run --project src/RiskMap.Cli -- discover 192.168.56.0/24
dotnet run --project src/RiskMap.Cli -- scan 192.168.56.128
dotnet run --project src/RiskMap.Cli -- analyze fixtures/2-scanned.json --ai none
dotnet run --project src/RiskMap.Cli -- report resultat.json --out rapport.html
```

| Option | Effet |
|---|---|
| `--out fichier.json` | Enregistre le résultat (sinon il est affiché) |
| `--html rapport.html` | Écrit aussi le rapport HTML |
| `--ai none\|local\|api\|local-then-api` | Choix de l'IA pour cette commande |
| `--ai-url`, `--ai-model` | Adresse et modèle de l'IA en ligne |
| `--offline` | CVE : seulement le cache |
| `--demo` (run) | Données d'exemple |
| `--real discovery,scanner,analysis` (run) | Seulement ces modules en vrai, les autres en démo |

## Architecture

```
Découverte ──► Scanner + système ──► Analyse (versions, CVE, score, IA) ──► Synthèse du réseau ──► Interface / rapport
IHostDiscovery   IPortScanner           IHostAnalyzer                           INetworkAnalyzer
                 IOsDetector
```

- Les données communes (`Host`, `Service`, `Vulnerability`, `RiskAssessment`, `ScanResult`) et les contrats entre modules
  sont dans `RiskMap.Core`. `ScanPipeline` enchaîne les étapes ; une erreur sur une machine est signalée sans arrêter le scan.
- Chaque contrat a une **fausse implémentation** (`RiskMap.Core/Fakes`) qui renvoie le réseau d'exemple : c'est ce qui a
  permis à chacun d'avancer en parallèle, et c'est le « Mode démo ».

| Projet | Contenu | Responsable |
|---|---|---|
| `src/RiskMap.Core` | Modèles, contrats, pipeline, paramètres, rapport HTML, données d'exemple | Équipe |
| `src/RiskMap.Discovery` | Ping parallèle, ARP, fabricant (OUI), nom d'hôte | Aida |
| `src/RiskMap.Scanner` | Ports TCP, bannières et sondes de version, système d'exploitation | Ilyass |
| `src/RiskMap.Analysis` | Bannière → logiciel + version, correspondance CPE, NVD + cache, score, IA | Chef de projet |
| `src/RiskMap.App` | Fenêtre principale et tableau de bord (Ilyass), carte (Aida), paramètres et rapport | Équipe |
| `src/RiskMap.Cli` | Outil en ligne de commande | Équipe |
| `rules/port-rules.json` | Règles de risque | Aida |
| `tests/RiskMap.Tests` | Tests automatiques | Équipe |

## Tests

```
dotnet test
```

104 tests (xUnit), sans réseau ni IA : lecture de vraies bannières (Metasploitable 2, Ubuntu, Windows, imprimante),
identifiants CPE, lecture des réponses NVD, calcul du score (dont l'exemple du cahier des charges), cache et mode hors
ligne, filtre des CVE inventées par l'IA, repli quand l'IA ne répond pas, sondes DNS et SMB, détection du système,
pipeline complet sur les données d'exemple, rapport HTML, paramètres et chiffrement des clés, et un vrai scan d'un petit
serveur local.

## Validation sur le laboratoire

Scan réel de `192.168.56.0/24` (Metasploitable 2 sur VMware, réseau host-only) en 40 à 50 secondes :

- **24 ports ouverts sur 24** trouvés sur Metasploitable, les mêmes que `nmap -sV`.
- Versions identifiées : vsftpd 2.3.4, OpenSSH 4.7p1, ISC BIND 9.4.2, Apache httpd 2.2.8, Samba 3.0.20, ProFTPD 1.3.1,
  MySQL 5.0.51a. Versions masquées : Postfix, Apache Tomcat (Coyote).
- CVE retrouvées dont CVE-2011-2523 (porte dérobée de vsftpd 2.3.4, CVSS 9,8) et des CVE activement exploitées.
- Système : Linux (Ubuntu), confiance 95 %. La passerelle VMware qui bloque le ping est retrouvée par ARP.
- Synthèses rédigées par une IA en ligne (Gemini) : toutes les CVE citées font partie des résultats de la NVD.

## Limites connues

- **Faux positifs** : une version ancienne peut déjà être corrigée par le système, d'où « potentiellement vulnérable ».
- **Versions masquées** : sans version, pas de recherche de CVE pour ce service.
- **Correspondance avec la NVD** : une table relie une quarantaine de logiciels courants à leurs identifiants NVD
  (`ProductCatalog`). Un logiciel absent est lu mais pas recherché (« logiciel non répertorié »). Seul le logiciel
  principal d'un service est analysé (ex. Apache, pas ses modules).
- **SMB** : la version n'est lue qu'en SMB1 (Samba, anciens Windows). Les Windows récents ont désactivé SMB1.
- **Système d'exploitation** : une estimation avec un niveau de confiance, pas une certitude.
- **Réseau** : un /16 au maximum ; ARP seulement sur un réseau directement relié à l'ordinateur ; ports TCP seulement.
- **NVD** : 5 requêtes par 30 secondes sans clé, d'où le cache.
- **Modèle local** : sur une machine sans carte graphique, la synthèse peut être lente.
- **VPN** : un VPN avec « kill switch » peut bloquer l'accès au réseau du labo (autoriser le réseau local, ou le couper
  pendant le scan).

## Cadre légal

On ne scanne que des réseaux qui nous appartiennent ou pour lesquels on a une autorisation. RiskMap demande cette
confirmation avant chaque scan réel. La démonstration se fait sur le laboratoire (réseau de machines virtuelles isolé),
jamais sur le réseau de l'école ou un réseau public.

## Structure du dépôt

```
RiskMap.sln
rules/port-rules.json          Règles de risque (modifiables sans toucher au code)
fixtures/                      Données d'exemple pour chaque étape (générées : RiskMap.Cli fixtures)
docs/                          Captures, exemple de rapport, guide du laboratoire
installer/RiskMap.iss          Script du programme d'installation (Inno Setup 6)
src/
  RiskMap.Core/                Modèles, contrats, pipeline, paramètres, rapport HTML, données d'exemple
  RiskMap.Discovery/           Découverte (+ data/oui.csv : registre OUI de l'IEEE)
  RiskMap.Scanner/             Ports, bannières, sondes, système d'exploitation
  RiskMap.Analysis/            Versions, CVE (NVD + cache), score, IA
  RiskMap.Cli/                 Outil en ligne de commande
  RiskMap.App/                 Interface WPF
tests/RiskMap.Tests/           Tests automatiques
```
