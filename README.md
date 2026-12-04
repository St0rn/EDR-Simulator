# CybersecurIT EDR Simulator

Crédit **St0rn**

Analyse statique et dynamique d’exécutables, inspection locale de processus Windows, rapports texte et JSON et lecture facultative du journal Sysmon.

## Démarrer

Depuis le dossier extrait, sous Windows x64 avec MSVC et le SDK Windows.

```cmd
build.bat
bin\edr_sim.exe -h
```

`--scan` lit le fichier, lance l’exécutable, surveille notamment AMSI dès la reprise du processus, inspecte son PID puis le termine s’il est encore actif. La fenêtre AMSI de démarrage dure au plus une seconde afin de couvrir les exécutables courts. Utilise uniquement des fichiers que tu acceptes d’exécuter. Le fichier n’est pas modifié.

```cmd
bin\edr_sim.exe --scan "C:\tests\exemple.exe" -o rapport.json
bin\edr_sim.exe --compare 1234 5678 -m all,sysmon -o comparaison.json
```

Des règles locales facultatives se chargent avec `--rules regles.txt` (`sha256:<empreinte> libellé` ou `hex:<octets> libellé`).

Le bilan fournit un **Evasion score** de `0 %` (très détectable par les contrôles activés) à `100 %` (aucun signal exploitable observé), avec une pénalité par détection dédupliquée. Ce score mesure uniquement la couverture du simulateur et ne garantit pas l’indétectabilité face à un EDR réel.

`--compare <nom-ou-PID-A> <nom-ou-PID-B>` inspecte deux processus actifs avec les mêmes modules. Le bilan indique le delta d’Evasion score, les détections communes et celles propres à chaque cible. `-o` produit un rapport comparatif TXT ou JSON.

`INSTALLER.bat` vérifie les outils et lance la compilation. `DIAGNOSTIC-SDK.md` décrit la vérification des en-têtes du SDK.

## Documentation

Le [guide des commandes et des détections](COMMANDES-ET-DETECTIONS.md) contient les modules, les codes d’alerte et les exemples d’utilisation. Le module `sysmon` utilise les événements déjà collectés sur la machine.

Le test `tests\smoke-test.ps1` couvre l’aide, un fichier bénin, une règle locale, un PE tronqué, un chemin inaccessible, la déduplication, le PID et les rapports.
