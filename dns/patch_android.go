//go:build android && cmfa

package dns

import (
	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/component/resolver"
)

// Replaced whole on a network change while queries read it: a slice read as it is written can pair one list's
// pointer with another's length.
var systemResolver atomic.TypedValue[[]dnsClient]

func FlushCacheWithDefaultResolver() {
	resolver.ClearCache()
	resolver.ResetConnection()
}

func UpdateSystemDNS(addr []string) {
	if len(addr) == 0 {
		systemResolver.Store(nil)
	}

	ns := make([]NameServer, 0, len(addr))
	for _, d := range addr {
		ns = append(ns, NameServer{Addr: d})
	}

	systemResolver.Store(transform(ns, nil))
}

func (c *systemClient) getDnsClients() ([]dnsClient, error) {
	return systemResolver.Load(), nil
}

func (c *systemClient) ResetConnection() {
	for _, r := range systemResolver.Load() {
		r.ResetConnection()
	}
}
