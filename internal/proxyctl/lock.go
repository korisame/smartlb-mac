package proxyctl

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// ErrLockTimeout dice che la sezione critica non si e' liberata in tempo.
//
// Nota deliberata: quando succede NON si procede lo stesso. Eseguire
// networksetup fuori dal lock significherebbe riaprire esattamente la corsa
// che questo pacchetto esiste per chiudere (due scrittori a meta' della lista
// dei servizi lasciano il Mac con meta' configurazione). La promessa di
// fail-open si mantiene in altro modo: ogni comando dentro la sezione critica
// ha un tetto di tempo, quindi l'attesa e' limitata, e chi ha urgenza deposita
// prima un intento di sicurezza che il detentore del lock applica per lui.
var ErrLockTimeout = errors.New("proxyctl: lock di mutazione occupato oltre il tempo massimo")

// ErrAlreadyRunning segnala che un altro processo dello stesso ruolo e' vivo.
var ErrAlreadyRunning = errors.New("proxyctl: un'altra istanza e' gia' in esecuzione")

// fileLock e' un flock(2) esclusivo. Il lock vive quanto il descrittore: se il
// processo muore, il kernel lo rilascia. Nessun file di lock "orfano" da
// ripulire a mano dopo un crash.
type fileLock struct{ f *os.File }

func openLockFile(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	return os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
}

// acquireLock attende al massimo timeout. L'attesa e' un poll breve invece di
// un flock bloccante perche' un guard che resta appeso per sempre e' peggio di
// un guard che riprova al tick dopo.
func acquireLock(path string, timeout time.Duration) (*fileLock, error) {
	f, err := openLockFile(path)
	if err != nil {
		return nil, fmt.Errorf("proxyctl: apertura lock: %w", err)
	}
	deadline := time.Now().Add(timeout)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return &fileLock{f: f}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			f.Close()
			return nil, fmt.Errorf("proxyctl: lock: %w", err)
		}
		if time.Now().After(deadline) {
			f.Close()
			return nil, ErrLockTimeout
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (l *fileLock) release() {
	if l == nil || l.f == nil {
		return
	}
	_ = syscall.Flock(int(l.f.Fd()), syscall.LOCK_UN)
	_ = l.f.Close()
	l.f = nil
}

// AcquireSingleton impedisce due guard o due app contemporanee. Il lock dura
// quanto il processo: la funzione restituita serve solo per i test e per le
// chiusure ordinate.
func AcquireSingleton(dir, name string) (func(), error) {
	if dir == "" {
		d, err := DefaultDir()
		if err != nil {
			return nil, err
		}
		dir = d
	}
	f, err := openLockFile(filepath.Join(dir, name+".lock"))
	if err != nil {
		return nil, fmt.Errorf("proxyctl: apertura lock %s: %w", name, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrAlreadyRunning
		}
		return nil, fmt.Errorf("proxyctl: lock %s: %w", name, err)
	}
	l := &fileLock{f: f}
	return l.release, nil
}
