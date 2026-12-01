package outboundgroup

import (
	"sync"
	"testing"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/provider"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"github.com/stretchr/testify/require"
)

// A pick stored while connections read the group's choice: `go test -race` reports the unguarded field.
func TestSelectorSetWhileRouting(t *testing.T) {
	proxies := []C.Proxy{
		adapter.NewProxy(outbound.NewDirectWithOption(outbound.DirectOption{Name: "a"})),
		adapter.NewProxy(outbound.NewDirectWithOption(outbound.DirectOption{Name: "bb"})),
	}
	pd, err := provider.NewCompatibleProvider("test", proxies, provider.NewHealthCheck(proxies, "", 0, 0, true, nil))
	require.NoError(t, err)
	s, err := NewSelector(GroupCommonOption{Name: "s"}, SelectorOption{DefaultSelected: "bb"}, nil, []P.ProxyProvider{pd})
	require.NoError(t, err)
	require.Equal(t, "bb", s.Now())

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			_ = s.Set([]string{"a", "bb"}[i%2])
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			_ = s.Now()
		}
	}()
	wg.Wait()
}
