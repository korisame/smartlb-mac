// Una sola app SmartLB per utente.
//
// Due copie dell'app sono due decisori indipendenti sullo stesso proxy: ognuno
// con il suo dwell, i suoi giri sani e il suo heartbeat, che si contraddicono
// a vicenda e fanno oscillare la configurazione di rete. Capita facilmente,
// perche' l'app parte da un LaunchAgent e si puo' lanciare anche a mano.
//
// Il lock e' un flock(2) sul file, quindi vive quanto il processo: se l'app
// viene uccisa, il kernel lo rilascia e la copia successiva parte senza
// bisogno di ripulire niente a mano.

import Foundation

/// Tiene aperto il descrittore per tutta la vita del processo: se venisse
/// chiuso, il lock cadrebbe e una seconda app potrebbe partire.
private var singleInstanceDescriptor: Int32 = -1

/// acquireSingleInstanceLock restituisce false se un'altra istanza e' viva.
@discardableResult
func acquireSingleInstanceLock(directory: String, name: String) -> Bool {
    try? FileManager.default.createDirectory(atPath: directory,
                                             withIntermediateDirectories: true,
                                             attributes: [.posixPermissions: 0o700])
    let path = (directory as NSString).appendingPathComponent(name + ".lock")
    let fd = open(path, O_CREAT | O_RDWR, 0o600)
    if fd < 0 {
        // Senza lock si preferisce partire: negare l'avvio dell'interruttore
        // per un problema di permessi sarebbe peggio del rischio che copre.
        return true
    }
    if flock(fd, LOCK_EX | LOCK_NB) != 0 {
        close(fd)
        return false
    }
    singleInstanceDescriptor = fd
    return true
}
