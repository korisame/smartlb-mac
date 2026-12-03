# Identità dei componenti SmartLB

L'aggiornamento conserva i tre wrapper nativi già registrati in Launch Services e le loro associazioni. Non crea altre voci di login. I nomi effettivi sono stati riletti dal database macOS degli elementi in background (`sfltool dumpbtm`, solo record SmartLB).

| Nome macOS | Label launchd | Eseguibile effettivo | Log |
|---|---|---|---|
| SmartLB - Motore rete | com.shaun.smartlbd | `bin/smartlbd` (Rust) | `~/Library/Logs/smartlb/smartlbd.err.log` |
| SmartLB - Protezione connessione | com.shaun.smartlb-guard | `bin/smartlb-guard` | `~/Library/Logs/smartlb/smartlb-guard.log` |
| SmartLB - Barra menu | com.shaun.smartlb-menubar | `SmartLB.app/Contents/MacOS/SmartLB` | `~/Library/Logs/smartlb/smartlb-menubar.log` |

Percorso di installazione di esempio: `$HOME/ClaudeCode/smartlb-mac`. I wrapper associati si trovano in `~/Applications/Automazioni/SmartLB - <funzione>.app`. Il supervisor `bin/smartlb-native-supervisor` è un figlio del motore, possiede soltanto la lease di protezione route e condivide il log del motore; non ha un LaunchAgent indipendente. Il preesistente helper privilegiato `com.shaun.smartlb-route-helper` resta invariato.

Stato: `smartlbctl proxy-state`; diagnostica solo lettura: `smartlbctl check-connectivity --route direct` e `--route socks`. Non riversare l'intero `launchctl print` nei report: può includere variabili d'ambiente riservate. Usare filtri mirati per PID, stato e percorso.

Arresto ordinato per manutenzione: disattivare il proxy attraverso `smartlbctl sysproxy-off`, fermare menu e guard, quindi `launchctl bootout "gui/$(id -u)/com.shaun.smartlbd"`. Il collegamento diretto deve essere verificato prima del cambio. Per riavviare usare gli stessi plist in `~/Library/LaunchAgents`; attendere heartbeat fresco dell'app e prove SOCKS valide prima di riabilitare. Non disabilitare la protezione né duplicare i writer dello stato.

Per rimuovere i soli elementi di avvio, dopo aver spento il proxy, eseguire il `bootout` dei tre label e conservare i relativi plist prima di rimuoverli. Dati di utilizzo e preferenze restano in `~/.config/smartlb`. Non rimuovere globalmente i dati degli elementi login per cambiare un nome.
