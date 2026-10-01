// Scalda Network.framework prima di qualunque altra cosa.
//
// Crash del 2026-09-06 (macOS 26.6.2, SmartLB 2.6.0): "BUG IN CLIENT OF
// LIBPLATFORM: Trying to recursively lock an os_unfair_lock" sulla coda
// com.apple.system.networkd.settings. Quando cambia la configurazione di
// rete, il framework aggiorna le sue impostazioni tenendo il proprio lock
// (networkd_settings_update_from_token_locked) e, se il contesto implicito
// del processo (nw_context) non esiste ancora, lo crea li' dentro: la
// creazione rilegge le impostazioni e riprende lo stesso lock, che non e'
// rientrante. Abort, e l'app muore proprio mentre la rete sta cambiando.
//
// Il contesto implicito si crea una volta sola per processo (dispatch_once).
// Crearlo subito all'avvio, prima che WebKit o le sonde possano far leggere
// le impostazioni e prima di qualunque notifica di rete, chiude la finestra.
// Il monitor resta vivo per tutta la vita del processo: non deve essere
// rilasciato, altrimenti il beneficio e' solo parziale.

import Foundation
import Network

private let networkWarmupMonitor = NWPathMonitor()
private let networkWarmupQueue = DispatchQueue(label: "com.shaun.smartlb.network-warmup")

/// Da chiamare come prima cosa nel processo, prima di NSApplication.
func warmUpNetworkFramework() {
    networkWarmupMonitor.pathUpdateHandler = { _ in }
    networkWarmupMonitor.start(queue: networkWarmupQueue)
    _ = networkWarmupMonitor.currentPath
}
