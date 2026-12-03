# CybersecurIT EDR Simulator

Crédit **St0rn**

Le simulateur inspecte un processus Windows par nom ou par PID. Il dispose de **dix modules locaux** et d’un **audit Sysmon facultatif**. Le rapport affiche les signaux observés, les contrôles tentés et les diagnostics disponibles.

## Compiler et afficher l’aide

Le projet se compile sous Windows x64 avec les outils C++ MSVC et le SDK Windows. Exécute ces commandes dans `cmd.exe` depuis le dossier extrait.

```cmd
build.bat
bin\edr_sim.exe -h
bin\edr_sim.exe --help
```

`build.bat` sélectionne la chaîne x64, vérifie les en-têtes attendus et produit `bin\edr_sim.exe`. `INSTALLER.bat` lance le diagnostic des outils et le build. Depuis PowerShell, le script d’installation accepte aussi ces commandes.

```powershell
.\installer.ps1
.\installer.ps1 -SkipBuild
.\installer.ps1 -InstallPrerequisites
.\tests\smoke-test.ps1
```

| Commande | Effet |
|---|---|
| `.\installer.ps1` | Détecte MSVC et lance la compilation. |
| `.\installer.ps1 -SkipBuild` | Vérifie la présence des outils MSVC. |
| `.\installer.ps1 -InstallPrerequisites` | Demande l’installation de Visual Studio Build Tools via `winget` si les outils manquent, puis compile. |
| `.\tests\smoke-test.ps1` | Vérifie l’aide, les scans, les exports et les codes de retour sur un processus Windows de test. |

En cas d’erreur SDK, `DIAGNOSTIC-SDK.md` contient la vérification des en-têtes `specstrings.h` et `specstrings_strict.h`. `build-msvc.cmd` est le script appelé par le lanceur et l’installateur pour initialiser MSVC.

## Lancer un scan

Le mode démonstration lance une instance intégrée, l’analyse par PID et l’arrête à la fin. Il accepte les options de module, de suivi continu et d’export.

```cmd
bin\edr_sim.exe --scan -m memory -o demo.json
```

Ouvre le Bloc-notes avant d’exécuter les exemples. Dans PowerShell, préfixe le chemin de l’exécutable par `.\`.

```cmd
bin\edr_sim.exe notepad.exe
bin\edr_sim.exe notepad.exe -m memory,ntdll,syscall -o scan.json
bin\edr_sim.exe notepad.exe -c -i 3000 -n 5 -o suivi.txt
bin\edr_sim.exe notepad.exe -m all,sysmon -v -o audit.json
```

Le nom peut correspondre à plusieurs instances. Pour choisir une instance précise, récupère son PID puis remplace `1234` par la valeur affichée.

```cmd
tasklist /FI "IMAGENAME eq notepad.exe"
bin\edr_sim.exe 1234 -m memory -o scan.json
echo %ERRORLEVEL%
```

### Options

| Option courte | Option longue | Effet |
|---|---|---|
| `-h` | `--help` | Affiche l’aide colorée, la syntaxe, les modules et les codes de sortie. |
| — | `--scan` | Démarre la cible de démonstration intégrée à la place du paramètre nom ou PID. |
| `-c` | `--continuous` | Répète le scan sur le même processus. Le suivi s’arrête à sa fermeture ou avec `Ctrl+C`. |
| `-i <ms>` | `--interval <ms>` | Attend entre les scans. La valeur par défaut est 5 000 ms, entre 100 et 3 600 000 ms. |
| `-n <n>` | `--max-scans <n>` | Limite le nombre de scans en mode continu. `0` signifie une durée illimitée. |
| `-m <liste>` | `--modules <liste>` | Sélectionne les modules par noms exacts séparés par des virgules. `all` sélectionne les dix modules locaux. |
| `-o <fichier>` | `--output <fichier>` | Écrit en JSON si le nom finit par `.json`. Les autres extensions produisent un rapport texte. |
| `-v` | `--verbose` | Affiche les diagnostics des modules dans le terminal. Les rapports exportés incluent ces diagnostics. |

Les dix modules locaux sont actifs par défaut. Ajoute `sysmon` à la liste pour lire le journal, par exemple `-m all,sysmon`. Le suivi continu affiche les scans successifs et exporte le dernier rapport.

## Détections

Les niveaux identifient la priorité du signal. Une alerte `CRITICAL` mérite une revue prioritaire. `HIGH` signale une anomalie forte, `MEDIUM` un indice à corroborer, `LOW` un contexte à examiner et `INFO` une observation ou un diagnostic. Le niveau d’un signal seul ne qualifie pas le processus.

Les codes ci-dessous correspondent aux catégories que le programme peut émettre. Un même code peut couvrir plusieurs signaux ou provenir de deux modules.

| Module | Catégorie | Signal émis | Niveau |
|---|---|---|---|
| `memory` | `MEMORY:RWX_PAGE` | Page mémoire accessible en lecture, écriture et exécution. | HIGH |
| `memory` | `MEMORY:UNBACKED_EXEC` | Mémoire privée exécutable sans fichier associé identifié. | MEDIUM |
| `memory` | `MEMORY:UNBACKED_EXEC` | Zone exécutable pour laquelle le module n’a pas identifié de fichier de mappage. | HIGH |
| `memory` | `MEMORY:SHELLCODE` | Correspondance avec une signature de code en mémoire. Le rapport précise le nom du motif reconnu. | CRITICAL |
| `memory` | `SYSCALL:DIRECT` | Séquence associée à un appel système dans une zone mémoire considérée atypique. | CRITICAL |
| `ntdll` | `INTEGRITY:NTDLL_PATCH` | Référence sur disque de NTDLL illisible. Cette entrée documente un problème de comparaison. | INFO |
| `ntdll` | `INTEGRITY:NTDLL_PATCH` | Différence sur le code d’une fonction surveillée de NTDLL entre la mémoire et le fichier de référence. | CRITICAL |
| `ntdll` | `INTEGRITY:NTDLL_PATCH` | Écarts observés dans la section de code `.text` de NTDLL. | HIGH ou CRITICAL |
| `etw` | `INTEGRITY:ETW_PATCH` | Modification du code d’une routine ETW surveillée. Le rapport indique la routine concernée. | CRITICAL |
| `amsi` | `INTEGRITY:AMSI_PATCH` | Modification du code d’une fonction AMSI surveillée. | CRITICAL |
| `amsi` | `INTEGRITY:AMSI_PATCH` | Écart dans la section de données `.data` du module AMSI. | HIGH |
| `thread` | `THREAD:SUSPICIOUS` | Adresse de départ d’un thread sans module chargé correspondant identifié. | CRITICAL |
| `thread` | `ANTIDEBUG:HWBP` | Indice de points d’arrêt matériels dans le contexte d’un thread. | MEDIUM |
| `module` | `MODULE:STOMPING` | Modification importante de la section de code d’un module par rapport au fichier. | CRITICAL |
| `module` | `MODULE:STOMPING` | Modification partielle observée dans la section de code. | MEDIUM |
| `module` | `MODULE:UNSIGNED` | Windows n’a pas trouvé de signature intégrée ou de catalogue enregistré lors de la vérification. | LOW |
| `module` | `MODULE:SIGNATURE_UNTRUSTED` | La validation de la signature renvoie un verdict de confiance défavorable. | MEDIUM |
| `module` | `MODULE:FILE_MISSING` | Le chemin sur disque d’un module chargé est introuvable. | MEDIUM |
| `syscall` | `SYSCALL:DIRECT` | Instruction d’appel système observée dans une zone considérée non standard. | HIGH |
| `syscall` | `SYSCALL:STUB` | Séquence reconnue comme un stub d’appel système. | CRITICAL |
| `behavior` | `BEHAVIOR:SUSPICIOUS` | Jeton du processus marqué comme élevé. | LOW |
| `behavior` | `BEHAVIOR:SUSPICIOUS` | Processus enfant observé. Le rapport fournit son nom et son PID. | MEDIUM |
| `antidebug` | `ANTIDEBUG:PEB` | Indicateur de débogage déclaré dans le PEB. | INFO |
| `antidebug` | `ANTIDEBUG:PEB` | Indicateurs de débogage liés au tas, observés via `NtGlobalFlag`. | LOW |
| `antidebug` | `ANTIDEBUG:DEBUGGER_PRESENT` | Windows signale un débogueur attaché via son API documentée. | INFO |
| `callstack` | `STACK:UNBACKED` | Pointeur d’instruction d’un thread hors des plages de modules identifiées. | CRITICAL |
| `callstack` | `STACK:UNBACKED` | Pointeurs potentiellement exécutables observés dans la pile brute. | HIGH |
| `sysmon` | `THREAD:INJECTION` | Événement 8 signalant une création de thread interprocessus. | MEDIUM |
| `sysmon` | `BEHAVIOR:PROCESS_ACCESS_EVENT` | Événement 10 signalant un accès au processus. Une application légitime peut produire cette observation. | INFO |
| `sysmon` | `INTEGRITY:PROCESS_TAMPERING` | Événement 25 signalant une manipulation de l’image du processus. | HIGH |

### Couverture du socle et observations supplémentaires

- **Mémoire et intégrité.** L’analyse locale couvre les permissions mémoire, les signatures, les plages exécutables, la comparaison de code avec le fichier sur disque et la comparaison de données AMSI. Les contrôles ETW visent `EtwEventWrite`, `EtwEventRegister`, `NtTraceEvent` et `NtTraceControl`. Les contrôles AMSI visent `AmsiScanBuffer`, `AmsiOpenSession` et `AmsiScanString`.
- **Pile et débogage.** L’inspecteur de pile lit le contexte et des emplacements de la pile brute. Il reprend le thread après l’inspection. Le rapport décrit des pointeurs candidats, avec l’indicateur de tas issu de `NtGlobalFlag` présenté dans le module de débogage.
- **Fichiers des modules.** L’audit Authenticode examine la signature intégrée puis consulte les catalogues locaux lorsque nécessaire. Il utilise le cache Windows et présente une vérification indisponible comme un diagnostic. Un verdict de confiance dépend du fichier accessible et des données de confiance locales. [Microsoft Learn — Authenticode](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/authenticode)
- **Événements de processus.** `sysmon` lit le journal existant `Microsoft-Windows-Sysmon/Operational` et rapproche le PID des événements avec l’heure de démarrage du processus. Chaque scan examine au plus 128 enregistrements correspondants sur les dernières 24 heures. Les événements peuvent réapparaître dans des scans successifs. Le module dépend des événements 8, 10 et 25 effectivement collectés et des droits de lecture du journal. [Microsoft Learn — Événements Sysmon](https://learn.microsoft.com/fr-fr/windows/security/operating-system-security/sysmon/sysmon-events)
- **Intégrité de l’analyse.** Les listes de modules adaptent la taille de leur tampon. Le parseur PE vérifie les bornes des en-têtes, des sections et des exports avant d’utiliser leurs données.

### Catégories déclarées

Ces noms existent dans le modèle de rapport. Le code actuel les réserve à de futurs signaux.

| Domaine | Catégories déclarées |
|---|---|
| Injection et pile | `INJECTION:APC`, `INJECTION:HOLLOW`, `STACK:SPOOFED` |
| Débogage et environnement | `ANTIDEBUG:TIMING`, `SANDBOX:DETECT` |
| Contenu et exécution | `EVASION:STRING_OBFS`, `EVASION:ENCRYPTED`, `EVASION:SLEEP_CRYPT`, `EVASION:HEAVENS_GATE` |
| Politique | `POLICY:APPLOCKER` |

Le signal Sysmon sur l’image utilise `INTEGRITY:PROCESS_TAMPERING`, la catégorie correspondant à la provenance de l’observation. Les contrôles locaux ETW et AMSI comparent l’intégrité du code ou des données. La lecture d’événements est assurée séparément par le module Sysmon.

## Lire le rapport

| Champ JSON | Signification |
|---|---|
| `target`, `pid` | Cible analysée. |
| `scan_number`, `continuous` | Numéro du scan et mode continu. |
| `scan_start_unix`, `scan_end_unix` | Heures Unix de début et de fin. |
| `status`, `win32_error` | État du scan et code Win32 disponible. |
| `checks_attempted`, `alerts_count` | Sommes des contrôles tentés et des détections comptabilisées. Plusieurs alertes peuvent accompagner un contrôle. |
| `modules[]` | Nom, compteurs, durée, diagnostics et alertes de chaque module. |
| `modules[].alerts[]` | Niveau, catégorie, description, détails, adresse, identifiant de thread et horodatage lorsque renseignés. |

Le bilan affiche deux compteurs, celui des alertes et celui des contrôles tentés. Une entrée de diagnostic peut être présente dans un module sans augmenter son total de détections, notamment lorsque la référence NTDLL est illisible. Lis le statut et les diagnostics avec les totaux.

| Statut | Signification |
|---|---|
| `completed` | Le scan s’est terminé avec des contrôles tentés. |
| `no_checks` | Aucun contrôle n’a été comptabilisé. Vérifie les modules choisis et les diagnostics. |
| `open_failed` | L’ouverture du processus a échoué. |
| `target_exited` | Le processus s’est arrêté avant ou pendant l’inspection. |
| `process_wait_failed` | La vérification de l’état du processus a échoué. |

```cmd
echo %ERRORLEVEL%
```

| Code | Signification |
|---|---|
| `0` | Scan terminé, ou fin normale du suivi après un scan réussi. |
| `1` | Argument ou cible invalide, ou scan indisponible. |
| `2` | Écriture du rapport impossible. |

## Repères dans les sources

| Élément | Fichier |
|---|---|
| Compilation x64 | `build.bat`, `build-msvc.cmd` |
| Aide et arguments | `src/main.cpp` |
| Cible de démonstration | `src/demo_process.hpp` |
| Exécution et suivi du processus | `src/edr_engine.hpp` |
| Dix modules locaux | `src/detections.hpp` |
| Authenticode | `src/signature_checks.hpp` |
| Journal Sysmon | `src/sysmon_audit.hpp` |
| Validation des PE | `src/pe_utils.hpp` |
| Catégories, statuts et exports | `src/telemetry.hpp` |
| Vérification sur Windows | `tests/smoke-test.ps1` |

L’inventaire est établi à partir des sources livrées. La compilation et le test natif sous Windows restent à exécuter.
