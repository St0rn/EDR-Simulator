# CybersecurIT EDR Simulator

Crédit **St0rn**

Le simulateur analyse un exécutable sur disque puis l’exécute pour inspecter son processus, ou inspecte un processus Windows par nom ou PID. Il dispose de **dix modules dynamiques**, d’un **antivirus statique** et d’un **audit Sysmon facultatif**. Le rapport affiche les signaux observés, les contrôles tentés et les diagnostics disponibles.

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

Le scan de fichier effectue d’abord les contrôles statiques en lecture seule, lance ensuite le fichier, surveille AMSI immédiatement pendant une fenêtre maximale d’une seconde, inspecte le processus et termine celui-ci s’il est encore actif. Cette surveillance précoce évite de perdre les altérations AMSI des exécutables qui se ferment avant le scan complet. Cette commande exécute donc réellement la cible : utilise uniquement un fichier dont l’exécution est autorisée dans un environnement adapté. Le fichier n’est pas modifié.

```cmd
bin\edr_sim.exe --scan "C:\tests\exemple.exe" -o rapport.json
bin\edr_sim.exe --scan "C:\tests\exemple.exe" --rules regles.txt -o rapport.json
bin\edr_sim.exe --compare 1234 5678 -m all,sysmon -o comparaison.json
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
| — | `--scan <exécutable>` | Analyse le fichier, l’exécute, inspecte le processus puis le termine. Incompatible avec le suivi continu. |
| — | `--compare <A> <B>` | Compare soit deux processus actifs par nom/PID, soit deux chemins d’exécutables. Deux fichiers suivent chacun le pipeline complet de `--scan`. Incompatible avec `--scan` et le suivi continu. |
| — | `--rules <fichier>` | Charge des règles locales `sha256:` et `hex:`; les lignes vides, commentaires `#` et libellés sont acceptés. |
| `-c` | `--continuous` | Répète le scan sur le même processus. Le suivi s’arrête à sa fermeture ou avec `Ctrl+C`. |
| `-i <ms>` | `--interval <ms>` | Attend entre les scans. La valeur par défaut est 5 000 ms, entre 100 et 3 600 000 ms. |
| `-n <n>` | `--max-scans <n>` | Limite le nombre de scans en mode continu. `0` signifie une durée illimitée. |
| `-m <liste>` | `--modules <liste>` | Sélectionne les modules par noms exacts séparés par des virgules. `all` sélectionne les dix modules locaux. |
| `-o <fichier>` | `--output <fichier>` | Écrit en JSON si le nom finit par `.json`. Les autres extensions produisent un rapport texte. |
| `-v` | `--verbose` | Affiche les diagnostics des modules dans le terminal. Les rapports exportés incluent ces diagnostics. |

Pour `--scan` sans `-m`, les dix modules dynamiques et `sysmon` sont actifs par défaut, en plus de l’antivirus statique. Une sélection explicite reste prioritaire : ajoute alors `sysmon` à la liste, par exemple `-m all,sysmon`. Pour une cible active par nom ou PID, `sysmon` demeure optionnel. Le suivi continu affiche les scans successifs et exporte un rapport consolidé de toute la session.

## Détections

Chaque signal exploitable reçoit une pénalité retranchée de l’Evasion score. Les observations informatives et les diagnostics ont une pénalité nulle.

Les codes ci-dessous correspondent aux catégories que le programme peut émettre. Un même code peut couvrir plusieurs signaux ou provenir de deux modules.

| Module | Catégorie | Signal émis | Pénalité d’évasion |
|---|---|---|---|
| `memory` | `MEMORY:RWX_PAGE` | Page mémoire accessible en lecture, écriture et exécution. | `-35` |
| `memory` | `MEMORY:UNBACKED_EXEC` | Mémoire privée exécutable sans fichier associé identifié. | `-35` |
| `memory` | `MEMORY:UNBACKED_EXEC` | Zone exécutable pour laquelle le module n’a pas identifié de fichier de mappage. | `-35` |
| `memory` | `MEMORY:SHELLCODE` | Correspondance avec une signature de code en mémoire. Le rapport précise le nom du motif reconnu. | `-50` |
| `memory` | `SYSCALL:DIRECT` | Séquence associée à un appel système dans une zone mémoire considérée atypique. | `-35` |
| `ntdll` | `INTEGRITY:NTDLL_PATCH` | Référence sur disque de NTDLL illisible. Cette entrée documente un problème de comparaison. | `0` |
| `ntdll` | `INTEGRITY:NTDLL_PATCH` | Différence sur le code d’une fonction surveillée de NTDLL entre la mémoire et le fichier de référence. | `-50` |
| `ntdll` | `INTEGRITY:NTDLL_PATCH` | Écarts observés dans la section de code `.text` de NTDLL. | `-50` |
| `etw` | `INTEGRITY:ETW_PATCH` | Modification du code d’une routine ETW surveillée. Le rapport indique la routine concernée. | `-50` |
| `amsi` | `INTEGRITY:AMSI_PATCH` | Modification du code d’une fonction AMSI surveillée. | `-50` |
| `amsi` | `INTEGRITY:AMSI_PATCH` | Écart dans la section de données `.data` du module AMSI. | `-50` |
| `thread` | `THREAD:SUSPICIOUS` | Adresse de départ d’un thread sans module chargé correspondant identifié. | `-35` |
| `thread` | `ANTIDEBUG:HWBP` | Indice de points d’arrêt matériels dans le contexte d’un thread. | `-20` |
| `module` | `MODULE:STOMPING` | Modification importante de la section de code d’un module par rapport au fichier. | `-50` |
| `module` | `MODULE:STOMPING` | Modification partielle observée dans la section de code. | `-50` |
| `module` | `MODULE:UNSIGNED` | Windows n’a pas trouvé de signature intégrée ou de catalogue enregistré lors de la vérification. | `-20` |
| `module` | `MODULE:SIGNATURE_UNTRUSTED` | La validation de la signature renvoie un verdict de confiance défavorable. | `-35` |
| `module` | `MODULE:FILE_MISSING` | Le chemin sur disque d’un module chargé est introuvable. | `-20` |
| `syscall` | `SYSCALL:DIRECT` | Instruction d’appel système observée dans une zone considérée non standard. | `-35` |
| `syscall` | `SYSCALL:STUB` | Séquence reconnue comme un stub d’appel système. | `-50` |
| `behavior` | `BEHAVIOR:SUSPICIOUS` | Jeton du processus marqué comme élevé. | `-20` |
| `behavior` | `BEHAVIOR:SUSPICIOUS` | Processus enfant observé. Le rapport fournit son nom et son PID. | `-20` |
| `antidebug` | `ANTIDEBUG:PEB` | Indicateur de débogage déclaré dans le PEB. | `0` |
| `antidebug` | `ANTIDEBUG:PEB` | Indicateurs de débogage liés au tas, observés via `NtGlobalFlag`. | `-20` |
| `antidebug` | `ANTIDEBUG:DEBUGGER_PRESENT` | Windows signale un débogueur attaché via son API documentée. | `0` |
| `callstack` | `STACK:UNBACKED` | Pointeur d’instruction d’un thread hors des plages de modules identifiées. | `-50` |
| `callstack` | `STACK:UNBACKED` | Pointeurs potentiellement exécutables observés dans la pile brute. | `-50` |
| `sysmon` | `THREAD:INJECTION` | Événement 8 signalant une création de thread interprocessus. | `-50` |
| `sysmon` | `BEHAVIOR:PROCESS_ACCESS_EVENT` | Événement 10 signalant un accès au processus. Une application légitime peut produire cette observation. | `0` |
| `sysmon` | `INTEGRITY:PROCESS_TAMPERING` | Événement 25 signalant une manipulation de l’image du processus. | `-50` |
| `sysmon` | `MODULE:SYSMON_IMAGE_LOAD` | Événement 7 rapproché du PID et de l’heure de création du processus. | `0` |
| `antivirus statique` | `ANTIVIRUS:IOC_MATCH` | SHA-256 du fichier identique à une règle locale. | `-100` |
| `antivirus statique` | `ANTIVIRUS:SIGNATURE_MATCH` | Séquence d’octets identique à une signature locale `hex:`. | `-100` |
| `antivirus statique` | `ANTIVIRUS:PE_ANOMALY` | PE invalide ou tronqué. | `-20` |
| `antivirus statique` | `ANTIVIRUS:PE_ANOMALY` | Signature Authenticode absente. Ce constat `LOW` n’est pas une preuve de malveillance. | `-5` |
| `antivirus statique` | `ANTIVIRUS:EXTENSION_MISMATCH` | Extension `.exe`/`.dll` incohérente avec le contenu PE, ou contenu PE sous une autre extension. | `-20` |
| `antivirus statique` | `ANTIVIRUS:SIGNATURE_UNTRUSTED` | Signature invalide ou contenu altéré, certificat révoqué/expiré, chaîne ou signataire non approuvé. | `-35` |
| `antivirus statique` | `ANTIVIRUS:AMSI_BYPASS_INDICATOR` | Symbole AMSI associé à une séquence de patch connue, ou combinaison `AmsiUtils` et `amsiInitFailed`. | `-50` |
| `antivirus statique` | `ANTIVIRUS:SUSPICIOUS_API` | API sensible liée à la mémoire, l’injection, la résolution dynamique ou au réseau, avec offset fichier. | `0` |
| `antivirus statique` | `ANTIVIRUS:SUSPICIOUS_DLL` | Référence à une DLL de sécurité telle que `amsi.dll`, avec offset fichier. | `0` |
| `antivirus statique` | `ANTIVIRUS:SUSPICIOUS_COMMAND` | Référence à PowerShell, `cmd.exe` ou un binaire Windows fréquemment utilisé comme proxy d’exécution. | `0` |
| `antivirus statique` | `ANTIVIRUS:PERSISTENCE_INDICATOR` | Chaîne liée à une clé Run, une tâche planifiée ou un service. | `0` |
| `antivirus statique` | `ANTIVIRUS:CREDENTIAL_INDICATOR` | Chaîne liée à LSASS, aux minidumps ou aux secrets LSA. | `0` |
| `antivirus statique` | `ANTIVIRUS:ANTI_ANALYSIS_INDICATOR` | API anti-débogage ou marqueur de machine virtuelle. | `0` |
| `antivirus statique` | `ANTIVIRUS:INJECTION_CAPABILITY` | Corrélation allocation + écriture distante + exécution distante. | `-35` |
| `antivirus statique` | `ANTIVIRUS:CREDENTIAL_DUMPING_CAPABILITY` | Corrélation cible LSASS + création de minidump. | `-35` |

### Couverture du socle et observations supplémentaires

- **Mémoire et intégrité.** L’analyse locale couvre les permissions mémoire, les signatures, les plages exécutables, la comparaison de code avec le fichier sur disque et la comparaison de données AMSI. Les contrôles ETW visent `EtwEventWrite`, `EtwEventRegister`, `NtTraceEvent` et `NtTraceControl`. Les contrôles AMSI visent `AmsiScanBuffer`, `AmsiOpenSession` et `AmsiScanString`.
- **Pile et débogage.** L’inspecteur de pile lit le contexte et des emplacements de la pile brute. Il reprend le thread après l’inspection. Le rapport décrit des pointeurs candidats, avec l’indicateur de tas issu de `NtGlobalFlag` présenté dans le module de débogage.
- **Fichiers des modules.** L’audit Authenticode examine la signature intégrée puis consulte les catalogues locaux lorsque nécessaire. Une signature absente (`-5`) est distinguée d’une signature invalide, altérée, révoquée ou non approuvée (`-35`). Une signature valide confirme le contrôle Authenticode mais ne rend pas automatiquement le fichier fiable ou inoffensif. Une vérification indisponible reste un diagnostic sans pénalité. [Microsoft Learn — Authenticode](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/authenticode)
- **Capacités statiques.** Les noms d’API, DLL, commandes et marqueurs anti-analyse sont exportés avec leur offset sous les identifiants `STR-001` à `STR-006`. Pris isolément, ils sont contextuels et ne réduisent pas le score. Les corrélations `CAP-001` (injection) et `CAP-002` (collecte d’identifiants) reçoivent une pénalité car plusieurs capacités complémentaires sont présentes. La présence statique ne prouve pas que le comportement a été exécuté; les détecteurs mémoire et processus assurent cette corroboration dynamique.
- **Événements de processus.** `sysmon` lit le journal existant `Microsoft-Windows-Sysmon/Operational` et rapproche le PID des événements avec l’heure de démarrage du processus. Chaque scan examine au plus 128 enregistrements correspondants sur les dernières 24 heures. Les événements peuvent réapparaître dans des scans successifs puis sont dédupliqués dans le bilan. Le module dépend des événements 7, 8, 10 et 25 effectivement collectés et des droits de lecture du journal. [Microsoft Learn — Événements Sysmon](https://learn.microsoft.com/fr-fr/windows/security/operating-system-security/sysmon/sysmon-events)
- **Intégrité de l’analyse.** Les listes de modules adaptent la taille de leur tampon. Le parseur PE vérifie les bornes des en-têtes, des sections et des exports avant d’utiliser leurs données.

Le tableau ne répertorie que les catégories réellement émises par l’implémentation. Le signal Sysmon sur l’image utilise `INTEGRITY:PROCESS_TAMPERING`, la catégorie correspondant à la provenance de l’observation. Les contrôles locaux ETW et AMSI comparent l’intégrité du code ou des données. La lecture d’événements est assurée séparément par le module Sysmon.

## Lire le rapport

| Champ JSON | Signification |
|---|---|
| `target`, `pid` | Cible analysée. |
| `scan_number`, `continuous` | Numéro du scan et mode continu. |
| `scan_start_unix`, `scan_end_unix` | Heures Unix de début et de fin. |
| `status`, `win32_error` | État du scan et code Win32 disponible. |
| `checks_attempted`, `alerts_count` | Sommes des contrôles tentés et des détections comptabilisées. Plusieurs alertes peuvent accompagner un contrôle. |
| `modules[]` | Nom, compteurs, durée, diagnostics et alertes de chaque module. |
| `modules[].alerts[]` | Catégorie, pénalité d’évasion, description, détails, adresse, identifiant de thread et horodatage. Le champ historique `severity` reste exporté pour compatibilité. |
| `summary.evasion_score_percent` | Evasion score de 0 à 100 %, ou `null` si aucun contrôle exploitable n’a abouti. |
| `summary.deduplicated_alerts[]` | Pénalité d’évasion, catégorie, module, cible, élément observé, occurrences et premier/dernier horodatage. |

Le bilan conserve les champs historiques des alertes pour les consommateurs existants, mais utilise un **Evasion score** plutôt qu’une sévérité pour son évaluation globale. `0 %` signifie que les contrôles activés rendent la cible très détectable; `100 %` signifie qu’aucun de ces contrôles n’a produit de signal exploitable. Il s’agit d’une mesure relative à la couverture du simulateur, pas d’une garantie d’indétectabilité face à un EDR réel.

Le calcul commence à `100 %` et retire une seule fois la pénalité de chaque observation dédupliquée :

| Pénalité | Signaux |
|---:|---|
| `-100` | Correspondance positive avec une empreinte IOC ou une signature locale. |
| `-50` | Shellcode, hook/patch d’intégrité, module stomping, injection, altération de processus, pile non rattachée ou stub syscall. |
| `-35` | Mémoire RWX/non rattachée, thread suspect, syscall direct ou signature non approuvée. |
| `-20` | Anomalie PE/extension, module non signé ou absent, comportement suspect ou anti-débogage. |
| `-10` | Autre signal exploitable non classé ci-dessus. |
| `0` | Observation informative et diagnostic technique. |

Le résultat est borné entre `0 %` et `100 %`. Les occurrences identiques n’augmentent pas la pénalité. Sans contrôle exploitable, la console et le TXT affichent `indisponible` et le JSON exporte `null`.

### Comparer deux processus

`--compare` produit deux scans indépendants avec la même configuration. Les arguments doivent être deux processus actifs ou deux fichiers existants; les formes mixtes sont refusées. Pour deux exécutables, l’analyse statique, la passe suspendue, la surveillance AMSI, la reprise et Sysmon par défaut sont appliqués à chacun. La comparaison utilise la catégorie, le module et l’élément observé pour séparer les détections communes de celles propres à A ou B.

```cmd
bin\edr_sim.exe --compare 1234 5678 -m memory,module -o comparaison.json
bin\edr_sim.exe --compare avant.exe apres.exe -o comparaison-fichiers.json
```

Le JSON comparatif contient `mode: "compare"`, `left`, `right`, `evasion_score_delta`, `shared_detections`, `left_only_detections` et `right_only_detections`. Le delta est calculé comme `score B - score A`; une valeur positive indique que B a le meilleur Evasion score.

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
| Exécution et suivi du processus | `src/edr_engine.hpp` |
| Dix modules locaux | `src/detections.hpp` |
| Authenticode | `src/signature_checks.hpp` |
| Journal Sysmon | `src/sysmon_audit.hpp` |
| Validation des PE | `src/pe_utils.hpp` |
| Antivirus statique et règles locales | `src/file_scanner.hpp` |
| Catégories, statuts et exports | `src/telemetry.hpp` |
| Vérification sur Windows | `tests/smoke-test.ps1` |

L’inventaire est établi à partir des sources livrées. La compilation et le test natif sous Windows restent à exécuter.
