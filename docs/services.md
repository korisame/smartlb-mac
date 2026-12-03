# Identità dei componenti SmartLB

L'aggiornamento conserva i tre wrapper nativi registrati in Launch Services e le loro associazioni, senza duplicare le voci di login.

| Nome macOS | Label launchd | Eseguibile effettivo | Log |
|---|---|---|---|
| SmartLB - Network Engine | io.github.korisame.smartlbd | `bin/smartlbd` (Rust) | `~/Library/Logs/smartlb/smartlbd.err.log` |
| SmartLB - Connection Guard | io.github.korisame.smartlb-guard | `bin/smartlb-guard` | `~/Library/Logs/smartlb/smartlb-guard.log` |
| SmartLB - Menu Bar | io.github.korisame.smartlb-menubar | `SmartLB.app/Contents/MacOS/SmartLB` | `~/Library/Logs/smartlb/smartlb-menubar.log` |

Percorso di installazione di esempio: `$HOME/.local/share/smartlb` (o il checkout locale / Homebrew `libexec`). I wrapper associati si trovano in `~/Applications/SmartLB - <funzione>.app`. Il supervisor `bin/smartlb-native-supervisor` è un figlio del motore, possiede soltanto la lease di protezione route e condivide il log del motore; non ha un LaunchAgent indipendente. Il helper privilegiato opzionale `io.github.korisame.smartlb-route-helper` gestisce esclusivamente i rank fisici tramite socket proprietario.

Stato: `smartlbctl proxy-state`; diagnostica solo lettura: `smartlbctl check-connectivity --route direct` e `--route socks`. Non riversare l'intero `launchctl print` nei report: può includere variabili d'ambiente riservate. Usare filtri mirati per PID, stato e percorso.

Arresto ordinato per manutenzione: disattivare il proxy attraverso `smartlbctl sysproxy-off`, fermare menu e guard, quindi `launchctl bootout "gui/$(id -u)/io.github.korisame.smartlbd"`. Il collegamento diretto deve essere verificato prima del cambio. Per riavviare usare `bin/smartlb-maintenance install` o i plist in `~/Library/LaunchAgents`; attendere heartbeat fresco dell'app e prove SOCKS valide prima di riabilitare. Non disabilitare la protezione né duplicare i writer dello stato.

Per rimuovere i soli elementi di avvio, dopo aver spento il proxy, eseguire il `bootout` dei tre label e conservare i relativi plist prima di rimuoverli. Dati di utilizzo e preferenze restano in `~/.config/smartlb`. Non rimuovere globalmente i dati degli elementi login per cambiare un nome.
