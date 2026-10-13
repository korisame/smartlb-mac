package main

import "context"

type outageObservation struct {
	generation                  uint64
	viaProxy, direct, proxyByIP bool
	cancelled                   bool
}

// Slow Internet checks never block heartbeat/listener safety checks. Only the
// main guard loop consumes the result or mutates its consecutive-failure count.
type l3Check struct {
	cancel context.CancelFunc
	result <-chan outageObservation
}

func startL3Check(generation uint64, check func(context.Context, uint64) outageObservation) *l3Check {
	ctx, cancel := context.WithCancel(context.Background())
	results := make(chan outageObservation, 1)
	go func() {
		observed := check(ctx, generation)
		observed.generation = generation
		observed.cancelled = ctx.Err() != nil
		results <- observed
	}()
	return &l3Check{cancel: cancel, result: results}
}

func (check *l3Check) poll() (outageObservation, bool) {
	select {
	case result := <-check.result:
		check.cancel()
		return result, true
	default:
		return outageObservation{}, false
	}
}

func checkOutage(ctx context.Context, generation uint64) outageObservation {
	out := outageObservation{generation: generation}
	out.viaProxy = httpOKViaSocks(ctx)
	if !out.viaProxy && ctx.Err() == nil {
		out.direct = httpOKDirect(ctx)
		if !out.direct && ctx.Err() == nil {
			out.proxyByIP = reachableByIPViaSocks(ctx)
		}
	}
	return out
}
