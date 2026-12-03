# CybersecurIT EDR Simulator

Crédit **St0rn**

Inspection locale de processus Windows, rapports texte et JSON et lecture facultative du journal Sysmon.

## Démarrer

Depuis le dossier extrait, sous Windows x64 avec MSVC et le SDK Windows.

```cmd
build.bat
bin\edr_sim.exe -h
```

Le mode démonstration crée une instance de test du simulateur, la scanne par PID et l’arrête à la fin.

```cmd
bin\edr_sim.exe --scan -m memory -o demo.json
```

`INSTALLER.bat` vérifie les outils et lance la compilation. `DIAGNOSTIC-SDK.md` décrit la vérification des en-têtes du SDK.

## Documentation

Le [guide des commandes et des détections](COMMANDES-ET-DETECTIONS.md) contient les modules, les codes d’alerte et les exemples d’utilisation. Le module `sysmon` utilise les événements déjà collectés sur la machine.

Le test `tests\smoke-test.ps1` couvre l’aide, le scan d’un processus Windows standard et les rapports.
