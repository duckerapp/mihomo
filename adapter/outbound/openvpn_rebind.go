package outbound

import (
	"context"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

// ducker: an OpenVPN session keeps its connected UDP or TCP socket when the phone moves to
// another network, and stalls like WireGuard (F-818) until ping-restart, two minutes by default.
// The client calls RebindOpenVPN with RebindWireGuard when the default network becomes another
// one. Ending the session lets the next connection make a new handshake on the current network,
// as ping-restart would; connections through the old session close, as they had stalled.

// RebindOpenVPN ends the running session of every OpenVPN outbound among adapters. Pass only the
// current config's outbounds.
func RebindOpenVPN(adapters ...C.ProxyAdapter) {
	for _, adapter := range adapters {
		if o := unwrapOpenVPN(adapter); o != nil && o.endSession() {
			log.Infoln("[OpenVPN](%s) session ended after network change", o.name)
		}
	}
}

// endSession waits for a start in progress, then ends the session it made, if any.
func (o *OpenVPN) endSession() bool {
	_ = o.runLock.Acquire(context.Background(), 1)
	stop := o.stopSession
	o.runLock.Release(1)
	if stop == nil {
		return false
	}
	stop()
	return true
}

// unwrapOpenVPN sees through the wrappers adapter/parser.go can put around an OpenVPN outbound.
// It repeats unwrapWireGuard, so that either fork group can be removed alone.
func unwrapOpenVPN(adapter C.ProxyAdapter) *OpenVPN {
	for {
		switch a := adapter.(type) {
		case *OpenVPN:
			return a
		case *autoCloseProxyAdapter:
			adapter = a.ProxyAdapter
		case *Udp443:
			adapter = a.ProxyAdapter
		default:
			return nil
		}
	}
}
