package outbound

import (
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

// ducker: the engine keeps one connected UDP socket to the peer and replaces it only after
// a failed read or write. When the phone switches from mobile data to Wi-Fi, the old network
// lingers and that socket keeps sending without an error, so the tunnel stalls until a restart.
// The client calls RebindWireGuard when the default network becomes another one.
// A new socket alone did not bring the tunnel back on the phone, while a VPN restart did; the
// likely reason is that the session then continues on the new network without a fresh handshake
// and its AmneziaWG decoys. Down and Up drop the session keys and open a new socket, so the
// first packets on the new network are a fresh handshake, as after a VPN restart.

// RebindWireGuard restarts the session of every started WireGuard and AmneziaWG outbound among
// adapters on a new socket, so the next handshake leaves through the current default network.
// Pass only the current config's outbounds: a replaced config's copy stays alive until garbage
// collection with the same private key, and its handshake would take the peer session away.
func RebindWireGuard(adapters ...C.ProxyAdapter) {
	for _, adapter := range adapters {
		w := unwrapWireGuard(adapter)
		if w == nil {
			continue
		}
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

// unwrapWireGuard sees through the wrappers adapter/parser.go can put around a WireGuard outbound.
func unwrapWireGuard(adapter C.ProxyAdapter) *WireGuard {
	for {
		switch a := adapter.(type) {
		case *WireGuard:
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
