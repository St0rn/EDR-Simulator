<div align="center">

# 🛡️ CybersecurIT EDR Simulator

### Analyse statique, inspection dynamique et télémétrie Windows
### Static analysis, dynamic inspection and Windows telemetry

Crédit / Credit **St0rn**

[![Windows CI](https://img.shields.io/github/actions/workflow/status/St0rn/EDR-Simulator/windows-ci.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=white&label=Windows%20CI&labelColor=172033&color=16A34A)](https://github.com/St0rn/EDR-Simulator/actions/workflows/windows-ci.yml)
[![C++17](https://img.shields.io/badge/C%2B%2B-17-2563EB?style=for-the-badge&logo=cplusplus&logoColor=white)](https://isocpp.org/)
[![Windows x64](https://img.shields.io/badge/Windows-x64-0078D4?style=for-the-badge&logo=windows&logoColor=white)](https://www.microsoft.com/windows)
[![MSVC](https://img.shields.io/badge/MSVC-Build-7C3AED?style=for-the-badge&logo=visualstudio&logoColor=white)](https://visualstudio.microsoft.com/)
[![GPLv3](https://img.shields.io/badge/License-GPLv3-16A34A?style=for-the-badge)](LICENSE)

[🇫🇷 Français](#-français) · [🇬🇧 English](#-english) · [🎯 Détections / Detections](#-catalogue-des-détections--detection-catalog) · [📊 Score](#-evasion-score) · [🧪 Tests](#-tests-et-validation--testing-and-validation)

</div>

---

> [!CAUTION]
> **FR — `--scan` exécute réellement le fichier fourni.** Utilisez uniquement des binaires autorisés, dans un environnement Windows isolé et adapté. Le fichier sur disque est lu, mais n’est pas modifié.
>
> **EN — `--scan` actually executes the supplied file.** Only use authorized binaries in a suitable isolated Windows environment. The file on disk is read, but not modified.

> **Licence — GPLv3.** Depuis le 8 décembre 2026, EDR-Simulator est distribué sous GPLv3 afin d’intégrer légalement des capacités inspirées de RedEdr. CybersecurIT et le crédit St0rn restent inchangés. Consultez [NOTICE.md](NOTICE.md). / Since December 8, 2026, EDR-Simulator is distributed under GPLv3 to legally integrate RedEdr-inspired capabilities. CybersecurIT and the St0rn credit remain unchanged.

## 🧭 Vue d’ensemble / Overview

```mermaid
%%{init: {"theme":"base","themeVariables":{"primaryColor":"#172033","primaryTextColor":"#ffffff","primaryBorderColor":"#38bdf8","lineColor":"#64748b","secondaryColor":"#1d4ed8","tertiaryColor":"#7c3aed","fontFamily":"Segoe UI"}}}%%
flowchart LR
    F["📄 Executable"] --> S["🔎 Static AV"]
    S --> P["⏸️ Suspended process"]
    P --> D["🧠 10 dynamic modules"]
    D --> A["▶️ Startup AMSI watch"]
    A --> R["⚙️ Runtime inspection"]
    R --> Y["📡 Sysmon correlation"]
    Y --> X["📊 Console · TXT · JSON"]

    classDef input fill:#0f766e,stroke:#5eead4,color:#fff;
    classDef inspect fill:#1d4ed8,stroke:#93c5fd,color:#fff;
    classDef runtime fill:#7c3aed,stroke:#c4b5fd,color:#fff;
    classDef output fill:#b45309,stroke:#fcd34d,color:#fff;
    class F input;
    class S,P,D inspect;
    class A,R,Y runtime;
    class X output;
```

| | Français | English |
|---|---|---|
| 🔎 **Statique / Static** | Validation PE, SHA-256, règles locales, Authenticode, chaînes ASCII/UTF-16 et corrélations de capacités. | PE validation, SHA-256, local rules, Authenticode, ASCII/UTF-16 strings and capability correlations. |
| 🧠 **Dynamique / Dynamic** | Mémoire, intégrité NTDLL/ETW/AMSI, threads, modules, syscalls, comportement, anti-débogage et piles. | Memory, NTDLL/ETW/AMSI integrity, threads, modules, syscalls, behavior, anti-debugging and call stacks. |
| 📡 **Télémétrie / Telemetry** | Processus, réseau, images, fichiers, registre, DNS, accès interprocessus et tampering via Sysmon. | Process, network, image, file, registry, DNS, cross-process access and tampering through Sysmon. |
| 📊 **Résultats / Results** | Déduplication, occurrences, premier/dernier horodatage et Evasion score explicable. | Deduplication, occurrence count, first/last timestamps and explainable Evasion score. |
| ⚖️ **Comparaison / Compare** | Deux processus ou deux exécutables avec signaux communs, différences et delta de score. | Two processes or executables with shared signals, differences and score delta. |

---

## 🇫🇷 Français

### Démarrage rapide

#### Prérequis

- Windows x64 ;
- Visual Studio Build Tools ou Visual Studio avec **MSVC C++ x64** ;
- Windows SDK ;
- PowerShell pour le smoke test.

Depuis une invite `cmd.exe` ouverte à la racine du dépôt :

```cmd
build.bat
bin\edr_sim.exe -h
bin\edr_sim.exe --scan "C:\tests\exemple.exe" -o rapport.json
```

`build.bat` initialise MSVC x64, vérifie les en-têtes attendus et produit `bin\edr_sim.exe`. `INSTALLER.bat` automatise le diagnostic et la compilation. L’alternative PowerShell propose :

```powershell
.\installer.ps1
.\installer.ps1 -SkipBuild
.\installer.ps1 -InstallPrerequisites
```

En cas d’erreur du SDK, consultez [DIAGNOSTIC-SDK.md](DIAGNOSTIC-SDK.md).

### Modes d’analyse

| Besoin | Commande | Fonctionnement |
|---|---|---|
| Scanner un exécutable | `edr_sim.exe --scan <chemin>` | Analyse statique, exécution et inspection dynamique ; dix modules et Sysmon par défaut. |
| Surveiller une exécution | `edr_sim.exe --monitor <chemin>` | Lance la cible et consolide les scans ainsi que les événements Sysmon jusqu’à sa fin. |
| Inspecter un processus | `edr_sim.exe <nom\|PID>` | Inspecte un processus actif ; Sysmon reste optionnel. |
| Suivre un processus | `edr_sim.exe <nom\|PID> -c` | Répète le scan et consolide toute la session. |
| Comparer deux processus | `edr_sim.exe --compare <A> <B>` | Accepte deux noms ou deux PID actifs. |
| Comparer deux fichiers | `edr_sim.exe --compare <A.exe> <B.exe>` | Applique le pipeline complet de `--scan` aux deux cibles. |

Le scan d’un fichier effectue les contrôles statiques, crée le processus suspendu pour une première inspection, le reprend, surveille AMSI immédiatement pendant au plus une seconde, consolide l’inspection en exécution et termine la cible si elle est encore active. Cette fenêtre précoce couvre aussi les exécutables de courte durée.

#### Exemples

```cmd
REM Scan complet et export JSON
bin\edr_sim.exe --scan "C:\tests\exemple.exe" -o rapport.json
bin\edr_sim.exe --monitor "C:\tests\exemple.exe" --args "--mode test" -i 1000 -o suivi.json

REM Scan avec indicateurs locaux
bin\edr_sim.exe --scan "C:\tests\exemple.exe" --rules regles.txt -o rapport.json

REM Inspection ciblée d’un processus actif
bin\edr_sim.exe notepad.exe -m memory,ntdll,syscall -o scan.json
bin\edr_sim.exe 1234 -m memory,module -v -o scan.txt

REM Suivi toutes les trois secondes, limité à cinq scans
bin\edr_sim.exe notepad.exe -c -i 3000 -n 5 -o suivi.json

REM Tous les modules et Sysmon sur un processus actif
bin\edr_sim.exe notepad.exe -m all,sysmon -o audit.json

REM Comparaison de processus et de fichiers
bin\edr_sim.exe --compare 1234 5678 -m all,sysmon -o comparaison.json
bin\edr_sim.exe --compare avant.exe apres.exe -o comparaison-fichiers.json
```

Pour trouver une instance précise :

```cmd
tasklist /FI "IMAGENAME eq notepad.exe"
bin\edr_sim.exe 1234 -m memory -o scan.json
echo %ERRORLEVEL%
```

### Options

| Courte | Longue | Description |
|---|---|---|
| `-h` | `--help` | Affiche l’aide, les modules et les codes de sortie. |
| — | `--scan <exécutable>` | Analyse, exécute, inspecte puis termine la cible si nécessaire. |
| — | `--monitor <exécutable>` | Lance et surveille la cible jusqu’à sa fin, `Ctrl+C` ou `-n`. |
| — | `--args <arguments>` | Transmet une chaîne d’arguments à la cible lancée. |
| — | `--compare <A> <B>` | Compare deux processus actifs ou deux exécutables. |
| — | `--rules <fichier>` | Charge des règles locales `sha256:` et `hex:`. |
| `-c` | `--continuous` | Répète le scan jusqu’à la fermeture ou `Ctrl+C`. |
| `-i <ms>` | `--interval <ms>` | Intervalle entre les scans, `5000` ms par défaut. |
| `-n <n>` | `--max-scans <n>` | Limite le suivi ; `0` signifie sans limite. |
| `-m <liste>` | `--modules <liste>` | Sélectionne les modules séparés par des virgules. |
| `-o <fichier>` | `--output <fichier>` | Exporte en JSON avec `.json`, sinon en TXT. |
| `-v` | `--verbose` | Affiche aussi les diagnostics techniques en console. |

Modules disponibles :

```text
memory, ntdll, etw, amsi, thread, module,
syscall, behavior, antidebug, callstack
```

`all` sélectionne les dix modules locaux. Avec `--scan` sans `-m`, `all` **et** `sysmon` sont implicites. Une sélection explicite est prioritaire : utilisez `-m all,sysmon` pour les conserver. Pour une cible active par nom ou PID, Sysmon n’est activé que sur demande.

### Règles locales

Le fichier passé à `--rules` accepte une règle par ligne. Les lignes vides, commentaires `#` et libellés sont permis.

```text
# Empreinte de test
sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef exemple

# Séquence d’octets de test
hex:DE AD BE EF signature-locale
```

Une empreinte positive émet `ANTIVIRUS:IOC_MATCH` ; une séquence positive émet `ANTIVIRUS:SIGNATURE_MATCH`. Les fichiers inaccessibles, règles invalides et contrôles indisponibles produisent un diagnostic, sans inventer une détection.

---

## 🇬🇧 English

### Quick start

#### Requirements

- Windows x64;
- Visual Studio Build Tools or Visual Studio with **MSVC C++ x64**;
- Windows SDK;
- PowerShell for the smoke test.

From a `cmd.exe` prompt opened at the repository root:

```cmd
build.bat
bin\edr_sim.exe -h
bin\edr_sim.exe --scan "C:\tests\sample.exe" -o report.json
```

`build.bat` initializes MSVC x64, checks the required headers and produces `bin\edr_sim.exe`. `INSTALLER.bat` automates diagnostics and compilation. PowerShell alternatives are also available:

```powershell
.\installer.ps1
.\installer.ps1 -SkipBuild
.\installer.ps1 -InstallPrerequisites
```

For SDK issues, see [DIAGNOSTIC-SDK.md](DIAGNOSTIC-SDK.md).

### Analysis modes

| Goal | Command | Behavior |
|---|---|---|
| Scan an executable | `edr_sim.exe --scan <path>` | Static analysis, execution and dynamic inspection; ten modules and Sysmon by default. |
| Monitor an execution | `edr_sim.exe --monitor <path>` | Launches the target and consolidates scans and Sysmon events until exit. |
| Inspect a process | `edr_sim.exe <name\|PID>` | Inspects an active process; Sysmon remains optional. |
| Monitor a process | `edr_sim.exe <name\|PID> -c` | Repeats scans and consolidates the full session. |
| Compare processes | `edr_sim.exe --compare <A> <B>` | Accepts two active process names or PIDs. |
| Compare files | `edr_sim.exe --compare <A.exe> <B.exe>` | Runs the full `--scan` pipeline for both targets. |

A file scan first performs static checks, creates the process suspended for a baseline inspection, resumes it, watches AMSI immediately for up to one second, consolidates runtime inspection, and terminates the target if it is still running. This early window also covers short-lived executables.

#### Examples

```cmd
REM Full scan and JSON export
bin\edr_sim.exe --scan "C:\tests\sample.exe" -o report.json
bin\edr_sim.exe --monitor "C:\tests\sample.exe" --args "--mode test" -i 1000 -o monitoring.json

REM Scan with local indicators
bin\edr_sim.exe --scan "C:\tests\sample.exe" --rules rules.txt -o report.json

REM Targeted inspection of an active process
bin\edr_sim.exe notepad.exe -m memory,ntdll,syscall -o scan.json
bin\edr_sim.exe 1234 -m memory,module -v -o scan.txt

REM Monitor every three seconds, up to five scans
bin\edr_sim.exe notepad.exe -c -i 3000 -n 5 -o monitoring.json

REM All modules and Sysmon on an active process
bin\edr_sim.exe notepad.exe -m all,sysmon -o audit.json

REM Compare processes and files
bin\edr_sim.exe --compare 1234 5678 -m all,sysmon -o comparison.json
bin\edr_sim.exe --compare before.exe after.exe -o file-comparison.json
```

Find a specific instance with:

```cmd
tasklist /FI "IMAGENAME eq notepad.exe"
bin\edr_sim.exe 1234 -m memory -o scan.json
echo %ERRORLEVEL%
```

### Options

| Short | Long | Description |
|---|---|---|
| `-h` | `--help` | Shows help, modules and exit codes. |
| — | `--scan <executable>` | Analyzes, executes, inspects and terminates the target if needed. |
| — | `--monitor <executable>` | Launches and monitors the target until exit, `Ctrl+C`, or `-n`. |
| — | `--args <arguments>` | Passes an argument string to the launched target. |
| — | `--compare <A> <B>` | Compares two active processes or two executables. |
| — | `--rules <file>` | Loads local `sha256:` and `hex:` rules. |
| `-c` | `--continuous` | Repeats scans until exit or `Ctrl+C`. |
| `-i <ms>` | `--interval <ms>` | Delay between scans, `5000` ms by default. |
| `-n <n>` | `--max-scans <n>` | Limits monitoring; `0` means unlimited. |
| `-m <list>` | `--modules <list>` | Selects comma-separated modules. |
| `-o <file>` | `--output <file>` | Exports JSON for `.json`, TXT otherwise. |
| `-v` | `--verbose` | Also shows technical diagnostics in the console. |

Available modules:

```text
memory, ntdll, etw, amsi, thread, module,
syscall, behavior, antidebug, callstack
```

`all` selects all ten local modules. With `--scan` and no `-m`, both `all` and `sysmon` are implicit. An explicit selection takes precedence: use `-m all,sysmon` to retain both. For an active process name or PID, Sysmon is only enabled when requested.

### Local rules

The file supplied through `--rules` accepts one rule per line. Blank lines, `#` comments and labels are supported.

```text
# Test hash
sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef sample

# Test byte sequence
hex:DE AD BE EF local-signature
```

A positive hash match emits `ANTIVIRUS:IOC_MATCH`; a positive byte match emits `ANTIVIRUS:SIGNATURE_MATCH`. Inaccessible files, invalid rules and unavailable checks result in actionable diagnostics rather than fabricated detections.

---

## 🎯 Catalogue des détections / Detection catalog

### Légende visuelle / Visual legend

| Couleur | Interprétation FR | EN meaning | Pénalité typique |
|---|---|---|---:|
| 🔴 | Correspondance ou altération fortement discriminante | High-confidence match or tampering | `-50` à `-100` |
| 🟠 | Capacité corrélée ou comportement significatif | Correlated capability or significant behavior | `-35` |
| 🟡 | Anomalie ou signal faible | Anomaly or weak signal | `-5` à `-20` |
| 🔵 | Observation contextuelle | Contextual observation | `0` |
| ⚪ | Diagnostic technique | Technical diagnostic | `0` |

Ces couleurs expliquent le barème ; le rapport conserve le champ historique `severity` pour compatibilité, mais l’évaluation globale repose sur l’Evasion score. / These colors explain the scoring scale; reports retain the historical `severity` field for compatibility, while overall evaluation uses the Evasion score.

### Mémoire, intégrité et processus / Memory, integrity and processes

| | Module | Catégorie / Category | Signal FR / EN | Points |
|---|---|---|---|---:|
| 🟠 | `memory` | `MEMORY:RWX_PAGE` | Page RWX / Read-write-execute page | `-35` |
| 🟠 | `memory` | `MEMORY:UNBACKED_EXEC` | Mémoire privée exécutable sans fichier / Unbacked executable private memory | `-35` |
| 🔴 | `memory` | `MEMORY:SHELLCODE` | Prologue et accès PEB corrélés dans une région privée exécutable / Correlated prologue and PEB access in private executable memory | `-50` |
| 🔴 | `ntdll` | `INTEGRITY:NTDLL_PATCH` | Écart du code ou `.text` / Code or `.text` mismatch | `-50` |
| 🔴 | `etw` | `INTEGRITY:ETW_PATCH` | Routine ETW modifiée / Modified ETW routine | `-50` |
| 🔴 | `amsi` | `INTEGRITY:AMSI_PATCH` | Code ou données AMSI modifiés / Modified AMSI code or data | `-50` |
| 🟠 | `thread` | `THREAD:SUSPICIOUS` | Départ dans une région privée exécutable sans fichier / Start address in unbacked private executable memory | `-35` |
| 🔵 | `thread` | `ANTIDEBUG:HWBP` | Breakpoint matériel observé, contexte uniquement / Observed hardware breakpoint, context only | `0` |
| 🔴 | `module` | `MODULE:STOMPING` | Code de module modifié / Modified module code | `-50` |
| 🟡 | `module` | `MODULE:UNSIGNED` | Module chargé non signé, signal faible / Unsigned loaded module, weak signal | `-5` |
| 🟠 | `module` | `MODULE:SIGNATURE_UNTRUSTED` | Verdict Authenticode défavorable / Untrusted Authenticode verdict | `-35` |
| 🟡 | `module` | `MODULE:FILE_MISSING` | Fichier du module absent / Missing module file | `-20` |
| 🔴 | `syscall` | `SYSCALL:STUB` | Stub x64 canonique complet hors NTDLL/Win32u / Complete canonical x64 stub outside NTDLL/Win32u | `-50` |
| 🔵 | `behavior` | `BEHAVIOR:SUSPICIOUS` | Processus élevé ou enfant, contexte uniquement / Elevated process or child process, context only | `0` |
| 🔵/🟡 | `antidebug` | `ANTIDEBUG:PEB` | Indicateurs PEB ou `NtGlobalFlag` / PEB or `NtGlobalFlag` indicators | `0` / `-20` |
| 🔵 | `antidebug` | `ANTIDEBUG:DEBUGGER_PRESENT` | Débogueur déclaré / Reported debugger | `0` |
| 🟠 | `callstack` | `STACK:UNBACKED` | RIP dans une région privée exécutable sans fichier / RIP in unbacked private executable memory | `-35` |

ETW surveille notamment `EtwEventWrite`, `EtwEventRegister`, `NtTraceEvent` et `NtTraceControl`. AMSI surveille `AmsiScanBuffer`, `AmsiOpenSession` et `AmsiScanString`. / ETW watches these routines; AMSI watches these scan and session entry points.

#### Profils avancés et disponibilité / Advanced profiles and availability

Le simulateur distingue un **constat observé** d’une capacité qui nécessiterait un capteur temps réel. Un contrôle non observable pendant un scan instantané produit un diagnostic `unavailable`, jamais une alerte inventée. / The simulator separates an **observed fact** from a capability requiring a real-time sensor. A check that cannot be observed during a point-in-time scan produces an `unavailable` diagnostic, never a fabricated alert.

| Famille | IDs actifs / Active IDs | Source et niveau de preuve / Source and evidence |
|---|---|---|
| AMSI | `AMSI-001`, `AMSI-002` | Comparaison des prologues mémoire avec `amsi.dll` sur disque ; alerte uniquement pour un patch/hook reconnu / memory-versus-disk prologue comparison; alerts only on a recognized patch/hook |
| AMSI | `AMSI-004` | Séquence exacte `B8 57 00 07 80 C3` à l’entrée d’une fonction AMSI / exact sequence at an AMSI function entry |
| AMSI | `AMSI-006` | Registre de débogage d’un thread pointant exactement sur une fonction AMSI / thread debug register points exactly at an AMSI function |
| Hooks | `HOOK-001` | Prologues NTDLL et comparaison complète de `.text` avec l’image disque ; les écarts non reconnus restent des diagnostics / NTDLL prologues and full `.text` disk comparison; unknown differences remain diagnostics |
| Syscalls | `SYSC-001` | Opcode `0F 05` en mémoire privée exécutable, observation contextuelle sans pénalité / raw opcode in private executable memory, contextual and zero-penalty |
| Syscalls | `SYSC-002`, `SYSC-005` | Stub x64 canonique complet hors NTDLL/Win32u ; `SYSC-002` précise que la région est RWX / complete canonical x64 stub outside NTDLL/Win32u; `SYSC-002` marks an RWX region |
| Injection | `INJ-001` | Sysmon 10 avec masque `PROCESS_ALL_ACCESS` vers la cible / Sysmon 10 with a full-access mask to the target |
| Injection | `INJ-004` | Sysmon 8, création de thread interprocessus / Sysmon 8 cross-process thread creation |
| Injection | `INJ-005`, `SYSC-006` | Adresse de départ de thread dans une région privée exécutable sans fichier / thread start in file-unbacked private executable memory |
| Injection | `INJ-010` | Sysmon 25, altération d’image de processus / Sysmon 25 process-image tampering |
| Mémoire | `MEM-ENT-001` | Entropie ≥ 7,50 sur au moins 4 Kio de mémoire privée exécutable ; signal heuristique à corroborer / entropy ≥ 7.50 over at least 4 KiB of private executable memory; heuristic requiring corroboration |
| Crypto | `STR-007` | Import PE confirmé de `BCryptDecrypt` ou `CryptDecrypt`, contexte uniquement / confirmed PE import, context only |

`AMSI-003`, `AMSI-005`, `HOOK-002` à `HOOK-006`, `SYSC-004` et les étapes `INJ-002/003/006/007/008/009` exigent une collecte ETW/kernel ou une instrumentation des appels pendant leur exécution. Le mode snapshot les signale donc comme indisponibles lorsqu’il ne possède pas cette provenance. `SYSC-003` n’est pas déclenché par un entier isolé : un SSN n’est accepté qu’au sein d’un stub décodé. Les profils de beacon/sommeil demandent plusieurs échantillons et s’appliquent au suivi continu, pas à une photographie unique. / These checks require ETW/kernel collection or call instrumentation while execution occurs. Snapshot mode therefore reports them unavailable when that provenance is absent. An isolated integer never triggers `SYSC-003`; an SSN is accepted only inside a decoded stub. Sleep/beacon profiles require several samples and do not apply to a single snapshot.

### Antivirus statique / Static antivirus

| | Catégorie / Category | Signal FR / EN | Points |
|---|---|---|---:|
| 🔴 | `ANTIVIRUS:IOC_MATCH` | SHA-256 présent dans les règles / SHA-256 found in local rules | `-100` |
| 🔴 | `ANTIVIRUS:SIGNATURE_MATCH` | Séquence `hex:` présente / Local `hex:` sequence found | `-100` |
| 🟡 | `ANTIVIRUS:PE_ANOMALY` | PE invalide ou tronqué / Invalid or truncated PE | `-20` |
| 🟡 | `ANTIVIRUS:PE_ANOMALY` | Signature absente, signal `LOW` / Missing signature, `LOW` signal | `-5` |
| 🟡 | `ANTIVIRUS:EXTENSION_MISMATCH` | Extension et contenu incohérents / Extension-content mismatch | `-20` |
| 🟠 | `ANTIVIRUS:SIGNATURE_UNTRUSTED` | Signature invalide/altérée/révoquée ou chaîne non approuvée / Invalid, tampered, revoked or untrusted signature | `-35` |
| 🔴 | `ANTIVIRUS:AMSI_BYPASS_INDICATOR` | Marqueurs CLR confirmés, ou patch associé aux imports de résolution/protection / Confirmed CLR markers, or patch correlated with resolution/protection imports | `-50` |
| 🔵 | `ANTIVIRUS:SUSPICIOUS_API` | API sensible confirmée dans la table d’import / Sensitive API confirmed in the import table | `0` |
| 🔵 | `ANTIVIRUS:SUSPICIOUS_DLL` | DLL de sécurité telle que `amsi.dll` / Security DLL such as `amsi.dll` | `0` |
| 🔵 | `ANTIVIRUS:SUSPICIOUS_COMMAND` | Interpréteur ou proxy d’exécution / Interpreter or execution proxy | `0` |
| 🔵 | `ANTIVIRUS:PERSISTENCE_INDICATOR` | Clé Run, tâche ou service / Run key, task or service | `0` |
| 🔵 | `ANTIVIRUS:CREDENTIAL_INDICATOR` | LSASS, minidump ou secret LSA / LSASS, minidump or LSA secret | `0` |
| 🔵 | `ANTIVIRUS:ANTI_ANALYSIS_INDICATOR` | API anti-debug ou marqueur de VM / Anti-debug API or VM marker | `0` |
| 🟠 | `ANTIVIRUS:INJECTION_CAPABILITY` | Allocation + écriture + exécution distante / Remote allocation + write + execution | `-35` |
| 🟠 | `ANTIVIRUS:CREDENTIAL_DUMPING_CAPABILITY` | LSASS + création de minidump / LSASS + minidump creation | `-35` |

Les API/DLL importées et les autres marqueurs ASCII ou UTF-16 sont exportés avec leur provenance et leur offset sous `STR-001` à `STR-006`. Une observation seule reste contextuelle ; `CAP-001` et `CAP-002` pénalisent uniquement une combinaison cohérente. / Imported APIs/DLLs and other ASCII or UTF-16 markers are exported with provenance and file offsets under `STR-001` through `STR-006`. A lone observation remains contextual; `CAP-001` and `CAP-002` only penalize coherent combinations.

Les noms d’API et de DLL sont validés dans la table d’import PE : leur simple présence comme texte ou comme règle embarquée ne suffit plus. Les signatures mémoire ne sont recherchées que dans les régions `MEM_PRIVATE` exécutables sans fichier associé. Les adresses de thread et RIP utilisent la provenance retournée par `VirtualQueryEx`, sans dépendre d’un instantané incomplet des modules. Les octets de relocalisation sont exclus de la comparaison de module-stomping. / API and DLL names are validated against the PE import table: plain text or embedded rule names are not sufficient. Memory signatures are only searched in executable, file-unbacked `MEM_PRIVATE` regions. Thread start addresses and RIPs use `VirtualQueryEx` provenance rather than an incomplete module snapshot. Relocation bytes are excluded from module-stomping comparisons.

#### Authenticode : trois verdicts distincts / three distinct outcomes

1. 🟡 **Absente / Missing** — signal `LOW`, pénalité unique `-5`. L’absence seule ne prouve pas une malveillance. / A `LOW` signal with a single `-5` penalty. Absence alone does not prove maliciousness.
2. 🟠 **Invalide, altérée ou révoquée / Invalid, tampered or revoked** — verdict distinct, `-35`.
3. 🔵 **Valide / Valid** — contrôle réussi, sans considérer automatiquement le fichier comme fiable ou inoffensif. / Successful validation does not automatically make a file trusted or harmless.

La vérification examine la signature intégrée puis les catalogues Windows disponibles. Une vérification indisponible reste un diagnostic sans pénalité. / The check examines the embedded signature and then available Windows catalogs. An unavailable check remains a zero-penalty diagnostic. [Microsoft Authenticode](https://learn.microsoft.com/windows-hardware/drivers/install/authenticode)

### Sysmon

| | ID | Catégorie / Category | Signal FR / EN | Points |
|---|---:|---|---|---:|
| 🔵 | `1` | `PROCESS:SYSMON_CREATE` | Création, ligne de commande et parent / Creation, command line and parent | `0` |
| 🔵 | `3` | `NETWORK:SYSMON_CONNECT` | Connexion réseau / Network connection | `0` |
| 🔵 | `7` | `MODULE:SYSMON_IMAGE_LOAD` | Image chargée corrélée / Correlated image load | `0` |
| 🔴 | `8` | `THREAD:INJECTION` | Thread interprocessus / Cross-process thread | `-50` |
| 🔵 | `10` | `BEHAVIOR:PROCESS_ACCESS_EVENT` | Accès au processus / Process access | `0` |
| 🔵 | `11` | `FILE:SYSMON_CREATE` | Création de fichier / File creation | `0` |
| 🔵 | `12–14` | `REGISTRY:SYSMON_CHANGE` | Création ou modification du registre / Registry creation or change | `0` |
| 🔵 | `22` | `NETWORK:SYSMON_DNS` | Requête DNS / DNS query | `0` |
| 🔴 | `25` | `INTEGRITY:PROCESS_TAMPERING` | Altération de l’image / Process image tampering | `-50` |

Le module lit `Microsoft-Windows-Sysmon/Operational`, rapproche le PID et l’heure de démarrage, et examine au plus 128 événements sur les dernières 24 heures. Sa couverture dépend de la configuration Sysmon et des droits de lecture. / The module reads `Microsoft-Windows-Sysmon/Operational`, correlates PID and process start time, and inspects up to 128 events from the previous 24 hours. Coverage depends on Sysmon configuration and log permissions. [Microsoft Sysmon](https://learn.microsoft.com/windows/security/operating-system-security/sysmon/sysmon-events)

### Héritage RedEdr / RedEdr lineage

La sélection des sources de télémétrie, l’enrichissement des événements par le contexte processus/modules et le déroulage de pile s’appuient sur l’architecture de [RedEdr par dobin](https://github.com/dobin/RedEdr). EDR-Simulator conserve une implémentation autonome C++17/MSVC : aucun driver, service PPL, contournement ELAM, injection KAPC ou hook intrusif n’est installé. Ces composants RedEdr nécessitent test-signing, WDK et une VM dédiée et ne sont donc pas activés par `--monitor`. / Telemetry-source selection, process/module event enrichment and stack walking build on RedEdr’s architecture. EDR-Simulator keeps a standalone C++17/MSVC implementation and installs no driver, PPL service, ELAM workaround, KAPC injection or intrusive hook.

---

## 📊 Evasion score

```mermaid
%%{init: {"theme":"base","themeVariables":{"primaryColor":"#172033","primaryTextColor":"#ffffff","lineColor":"#64748b","fontFamily":"Segoe UI"}}}%%
flowchart LR
    A["100%\nStarting score"] --> B["Deduplicate\ncategory + module + observation"]
    B --> C["Add penalties\nonce per unique finding"]
    C --> D{"Usable checks?"}
    D -- No --> E["Unavailable / null"]
    D -- Yes --> F["max(0, 100 - penalties)"]

    classDef start fill:#0f766e,stroke:#5eead4,color:#fff;
    classDef work fill:#1d4ed8,stroke:#93c5fd,color:#fff;
    classDef decision fill:#7c3aed,stroke:#c4b5fd,color:#fff;
    classDef stop fill:#b91c1c,stroke:#fca5a5,color:#fff;
    classDef result fill:#15803d,stroke:#86efac,color:#fff;
    class A start;
    class B,C work;
    class D decision;
    class E stop;
    class F result;
```

- **FR :** `0 %` signifie que la cible est très détectable par les contrôles exécutés ; `100 %` signifie qu’aucun signal pénalisant n’a été observé. Sans contrôle exploitable, la console et le TXT affichent `indisponible`, et le JSON exporte `null`.
- **EN:** `0%` means the target is highly detectable by the checks that ran; `100%` means no penalized signal was observed. With no usable check, console and TXT show `indisponible`, while JSON exports `null`.

> [!IMPORTANT]
> Le score mesure uniquement la couverture et les constats de ce simulateur. Il ne garantit pas l’indétectabilité face à un EDR ou antivirus réel. / The score only measures this simulator’s coverage and observations. It never guarantees evasion against a real EDR or antivirus.

```text
score = max(0, 100 - sum(deduplicated penalties))
```

| Points | Barème FR / EN |
|---:|---|
| `-100` | Correspondance IOC ou signature locale / IOC or local signature match |
| `-50` | Shellcode corrélé, patch confirmé, stomping, injection, tampering, stub syscall ou AMSI bypass |
| `-35` | Mémoire RWX/non rattachée, thread/RIP en mémoire privée exécutable, signature non fiable ou capacité corrélée |
| `-20` | PE invalide, extension incohérente, module non signé/absent, comportement ou anti-debug |
| `-10` | Autre signal exploitable / Other actionable signal |
| `-5` | Signature Authenticode absente sur le fichier cible / Missing target-file Authenticode signature |
| `0` | Observation contextuelle ou diagnostic / Context or diagnostic |

Une observation répétée n’ajoute pas de pénalité. Le bilan conserve son nombre d’occurrences et ses horodatages de première et dernière observation. / Repeated observations do not add penalties. The summary retains occurrence count and first/last timestamps.

---

## 📦 Rapports et exports / Reports and exports

La console, le TXT et le JSON reposent sur le même bilan. Le suivi continu agrège toute la session ; un scan unique utilise directement son résultat. / Console, TXT and JSON use the same summary. Continuous mode aggregates the full session; a single scan directly uses its result.

| Champ / Field | Description FR / EN |
|---|---|
| `target`, `pid` | Cible analysée / Analyzed target |
| `scan_number`, `continuous` | Numéro du scan et mode / Scan number and mode |
| `scan_start_unix`, `scan_end_unix` | Début et fin Unix / Unix start and end times |
| `status`, `win32_error` | État et code Win32 / Status and Win32 code |
| `checks_attempted`, `alerts_count` | Contrôles tentés et alertes / Attempted checks and alerts |
| `modules[]` | Compteurs, durée, diagnostics et alertes par module / Per-module counters, duration, diagnostics and alerts |
| `modules[].alerts[]` | Catégorie, pénalité, description, détail, adresse, thread et heure / Category, penalty, description, details, address, thread and time |
| `summary.evasion_score_percent` | Score de `0` à `100`, ou `null` / Score from `0` to `100`, or `null` |
| `summary.deduplicated_alerts[]` | Module, cible, observation, occurrences et première/dernière heure / Module, target, observation, occurrences and first/last time |

### Comparaison A/B / A/B comparison

```mermaid
%%{init: {"theme":"base","themeVariables":{"primaryColor":"#172033","primaryTextColor":"#ffffff","lineColor":"#64748b","fontFamily":"Segoe UI"}}}%%
flowchart TB
    A["Target A"] --> SA["Same scan configuration"]
    B["Target B"] --> SB["Same scan configuration"]
    SA --> C["Normalize + deduplicate"]
    SB --> C
    C --> SH["Shared detections"]
    C --> LA["A only"]
    C --> RB["B only"]
    C --> DE["Score delta = B - A"]

    classDef target fill:#0f766e,stroke:#5eead4,color:#fff;
    classDef scan fill:#1d4ed8,stroke:#93c5fd,color:#fff;
    classDef merge fill:#7c3aed,stroke:#c4b5fd,color:#fff;
    classDef out fill:#b45309,stroke:#fcd34d,color:#fff;
    class A,B target;
    class SA,SB scan;
    class C merge;
    class SH,LA,RB,DE out;
```

Le JSON comparatif contient `mode`, `left`, `right`, `evasion_score_delta`, `shared_detections`, `left_only_detections` et `right_only_detections`. Un delta positif signifie que B obtient le meilleur score. / The comparison JSON contains these fields. A positive delta means B has the higher score.

### Statuts et sorties / Status and exit codes

| Statut / Status | Signification / Meaning |
|---|---|
| `completed` | Scan terminé avec des contrôles / Scan completed with attempted checks |
| `no_checks` | Aucun contrôle comptabilisé / No check was counted |
| `open_failed` | Ouverture du processus impossible / Process could not be opened |
| `target_exited` | Cible terminée avant ou pendant le scan / Target exited before or during inspection |
| `process_wait_failed` | Échec de vérification de l’état / Process state check failed |

| Code | Signification / Meaning |
|---:|---|
| `0` | Exécution terminée / Execution completed |
| `1` | Entrée invalide ou scan indisponible / Invalid input or unavailable scan |
| `2` | Écriture du rapport impossible / Report write failure |

---

## 🧪 Tests et validation / Testing and validation

Le smoke test couvre l’aide, un fichier bénin, une règle SHA-256 locale, un PE tronqué, un chemin inaccessible, la déduplication, Authenticode, des indicateurs AMSI/API synthétiques, l’activation par défaut des dix modules et de Sysmon, le PID, les comparaisons de processus et de fichiers, ainsi que la cohérence du score JSON.

The smoke test covers help output, a benign file, a local SHA-256 rule, a truncated PE, an inaccessible path, deduplication, Authenticode, synthetic AMSI/API indicators, default activation of all ten modules and Sysmon, PID scanning, process/file comparison, and JSON score consistency.

```powershell
.\tests\smoke-test.ps1
```

La CI GitHub recompile avec MSVC x64 et exécute ce test à chaque push et pull request. / GitHub CI rebuilds with MSVC x64 and runs this test for every push and pull request.

## 🗂️ Architecture du dépôt / Repository map

| Composant / Component | Emplacement / Location |
|---|---|
| Compilation x64 / x64 build | `build.bat`, `build-msvc.cmd` |
| CLI, exécution, comparaison / CLI, execution, compare | `src/main.cpp` |
| Orchestration / Scan orchestration | `src/edr_engine.hpp` |
| Modules dynamiques / Dynamic modules | `src/detections.hpp` |
| Antivirus statique / Static antivirus | `src/file_scanner.hpp` |
| Validation PE / PE validation | `src/pe_utils.hpp` |
| Authenticode | `src/signature_checks.hpp` |
| Sysmon | `src/sysmon_audit.hpp` |
| Alertes, score, exports / Alerts, score, exports | `src/telemetry.hpp` |
| Non-régression / Regression tests | `tests/smoke-test.ps1` |

## ⚖️ Positionnement / Scope

**FR —** EDR Simulator est un outil de laboratoire défensif et pédagogique. Une chaîne, une API sensible, l’absence de signature ou un accès processus peuvent être légitimes. Leur valeur vient du contexte, des corrélations, des preuves dynamiques et de la télémétrie système.

**EN —** EDR Simulator is a defensive lab and educational tool. A string, sensitive API, missing signature or process access may be legitimate. Context, correlations, dynamic evidence and system telemetry give those signals their value.

---

<div align="center">

### 🛡️ CybersecurIT

EDR Simulator · Crédit / Credit **St0rn**

</div>
