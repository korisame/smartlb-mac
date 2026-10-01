package proxyctl

import (
	"context"

	"github.com/shaun/smartlb-mac/internal/sysproxy"
)

// SysApplier e' l'unico punto del progetto che ha il permesso di chiamare le
// primitive di mutazione di sysproxy. Il test architetturale del pacchetto
// verifica che nessun altro le nomini: e' quello che impedisce a un futuro
// "solo una riga qui" di riaprire la corsa fra guard, app e CLI.
type SysApplier struct{}

func (SysApplier) Enable(host string, port int) ([]string, error) {
	return sysproxy.EnableSOCKS(context.Background(), host, port)
}

func (SysApplier) Disable() ([]string, error) {
	return sysproxy.Disable(context.Background())
}

// EnableContext e DisableContext sono le varianti usate dal coordinatore: il
// context porta il tetto di tempo dell'intera mutazione e la cancellazione
// quando arriva un intento di sicurezza applicabile.
func (SysApplier) EnableContext(ctx context.Context, host string, port int) ([]string, error) {
	return sysproxy.EnableSOCKS(ctx, host, port)
}

func (SysApplier) DisableContext(ctx context.Context) ([]string, error) {
	return sysproxy.Disable(ctx)
}

// Enabled e' la lettura globale scutil. Riflette solo il servizio attivo,
// quindi il coordinatore non la usa piu' per decidere se uno spegnimento
// fallito sia in realta' riuscito; resta nel contratto per compatibilita' e
// per la diagnostica dei chiamanti.
func (SysApplier) Enabled() bool {
	return sysproxy.AnySocksEnabled()
}
