; Programme d'installation de RiskMap (Inno Setup 6, https://jrsoftware.org/isinfo.php).
;
; 1) Publier l'application autonome : elle embarque .NET, rien d'autre à installer sur le poste cible.
;      dotnet publish src/RiskMap.App/RiskMap.App.csproj -c Release -r win-x64 --self-contained true
; 2) Compiler ce script depuis la racine du dépôt :
;      ISCC.exe installer\RiskMap.iss
;    Résultat : installer\Output\RiskMap-Setup.exe
;
; L'installation se fait pour l'utilisateur courant, sans droits d'administrateur
; (dossier %LOCALAPPDATA%\Programs\RiskMap). Un administrateur peut choisir « tous les utilisateurs ».

#define AppName "RiskMap"
#define AppVersion "1.0.0"
#define AppPublisher "Ilyass Bougdour, Aida Ndiaye, Abdelali Selouani (Master 2 OPSIE, Université Lumière Lyon 2)"
#define AppExeName "RiskMap.exe"
#define PublishDir "..\src\RiskMap.App\bin\Release\net8.0-windows\win-x64\publish"

[Setup]
AppId={{5A85432F-4711-43DE-A49C-AD18324229D9}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
AppComments=Inventaire et cartographie d'un réseau, recherche de vulnérabilités (CVE) et synthèse par IA.
VersionInfoVersion={#AppVersion}
VersionInfoDescription=Programme d'installation de {#AppName}
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=Output
OutputBaseFilename=RiskMap-Setup
SetupIconFile=..\src\RiskMap.App\riskmap.ico
UninstallDisplayIcon={app}\{#AppExeName}
UninstallDisplayName={#AppName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ShowLanguageDialog=no

[Languages]
Name: "french"; MessagesFile: "compiler:Languages\French.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
; L'application publiée (exécutable, .NET embarqué, fichier de règles rules\port-rules.json, liste des fabricants data\oui.csv).
Source: "{#PublishDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExeName}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExeName}"; Description: "{cm:LaunchProgram,{#AppName}}"; Flags: nowait postinstall skipifsilent
