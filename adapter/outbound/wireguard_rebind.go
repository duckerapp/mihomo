package outbound

import (
	"sync"

	"github.com/metacubex/mihomo/log"
)

// ducker: the engine keeps one connected UDP socket to the peer and replaces it only after
// a failed read or write. When the phone switches from mobile data to Wi-Fi, the old network
// lingers and that socket keeps sending without an error, so the tunnel stalls until a restart.
// The client calls RebindWireGuard on every network change, next to the mux reset.
// A new socket alone is not enough: the session would continue on the new network with plain
// transport packets, and a flow that starts without the AmneziaWG decoy packets stays dead on
// networks that filter WireGuard. Down and Up drop the session keys and open a new socket, so the
// first packets on the new network are a fresh handshake with its decoys, as after a VPN restart.

var wireguardRegistry = struct {
	sync.Mutex
	outbounds map[*WireGuard]struct{}
}{outbounds: make(map[*WireGuard]struct{})}

func registerWireGuard(w *WireGuard) {
	wireguardRegistry.Lock()
	wireguardRegistry.outbounds[w] = struct{}{}
	wireguardRegistry.Unlock()
}

func unregisterWireGuard(w *WireGuard) {
	wireguardRegistry.Lock()
	delete(wireguardRegistry.outbounds, w)
	wireguardRegistry.Unlock()
}

// RebindWireGuard restarts the session of every started WireGuard and AmneziaWG outbound on a new
// socket, so the next handshake leaves through the current default network.
func RebindWireGuard() {
	wireguardRegistry.Lock()
	outbounds := make([]*WireGuard, 0, len(wireguardRegistry.outbounds))
	for w := range wireguardRegistry.outbounds {
		outbounds = append(outbounds, w)
	}
	wireguardRegistry.Unlock()

	for _, w := range outbounds {
		w.deviceMutex.Lock()
		wgDevice := w.device
		w.deviceMutex.Unlock()
		if wgDevice == nil {
			continue
		}
		if err := wgDevice.Down(); err != nil {
			log.Warnln("[WG](%s) restart after network change: %v", w.option.Name, err)
			continue
		}
		if err := wgDevice.Up(); err != nil {
			log.Warnln("[WG](%s) restart after network change: %v", w.option.Name, err)
			continue
		}
		log.Infoln("[WG](%s) restarted after network change", w.option.Name)
	}
}
