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

// A proxy whose health the test sets.
type healthProxy struct {
	C.Proxy
	name    string
	healthy bool
}

func (p healthProxy) Name() string                { return p.name }
func (p healthProxy) AliveForTestUrl(string) bool { return p.healthy }

// A pin that went down leaves the group to the next alive member, on the first call as well (F-734).
func TestFallbackSkipsADeadPinToTheNextAliveMember(t *testing.T) {
	nodes := []C.Proxy{
		healthProxy{name: "first-offline"},
		healthProxy{name: "pinned-offline"},
		healthProxy{name: "healthy", healthy: true},
	}
	pd, err := provider.NewCompatibleProvider("test", nodes, provider.NewHealthCheck(nodes, "", 0, 0, true, nil))
	require.NoError(t, err)
	f, err := NewFallback(GroupCommonOption{Name: "f"}, FallbackOption{}, nodes[2], []P.ProxyProvider{pd})
	require.NoError(t, err)

	f.ForceSet("pinned-offline")
	require.Equal(t, "healthy", f.Now())
	require.Equal(t, "healthy", f.Now())
}

// Picks and reads of the fastest member at once: `go test -race` reports an unguarded fastNode (F-734).
func TestURLTestPickWhileRouting(t *testing.T) {
	proxies := []C.Proxy{
		adapter.NewProxy(outbound.NewDirectWithOption(outbound.DirectOption{Name: "a"})),
		adapter.NewProxy(outbound.NewDirectWithOption(outbound.DirectOption{Name: "bb"})),
	}
	pd, err := provider.NewCompatibleProvider("test", proxies, provider.NewHealthCheck(proxies, "", 0, 0, true, nil))
	require.NoError(t, err)
	u, err := NewURLTest(GroupCommonOption{Name: "u"}, URLTestOption{}, proxies[0], []P.ProxyProvider{pd})
	require.NoError(t, err)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			u.ForceSet(proxies[i%2].Name())
			_ = u.Now()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			_ = u.Now()
		}
	}()
	wg.Wait()
}
