
#define MyAppName "DataSecure Transfer"
#define MyAppVersion "1.1.0"
#define MyAppPublisher "DataSecure Transfer"
#define MyAppExeName "DataSecureTransfer.exe"

[Setup]
AppId={{8C2D5A71-9B34-4E62-A7F1-5D0C9E83B641}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={localappdata}\Programs\DataSecureTransfer
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=output
OutputBaseFilename=DataSecureTransfer-Setup-1.1.0
UninstallDisplayIcon={app}\DataSecureTransfer.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupIconFile=..\assets\datasecure_icon.ico

[Languages]
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"

[Tasks]
Name: "desktopicon"; Description: "Crear un acceso directo en el escritorio"; GroupDescription: "Accesos directos adicionales:"; Flags: unchecked

[Files]
Source: "..\dist\DataSecureTransfer\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Iniciar DataSecure Transfer"; Flags: postinstall nowait skipifsilent
