package executor

import (
	"testing"

	mihomoHttp "github.com/metacubex/mihomo/component/http"
	"github.com/metacubex/mihomo/component/geodata"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/tunnel"
)

// A candidate's parse must not reach the live config's traffic settings: a running VPN would send
// new connections by the candidate's mode until the parse ends.
func TestTemporaryUpdateGeneralKeepsTrafficSettings(t *testing.T) {
	live := GetGeneral()
	t.Cleanup(func() { updateGeneral(live, false) })

	tunnel.SetMode(tunnel.Rule)
	resolver.DisableIPv6 = false
	geodata.SetGeodataMode(false)
	mihomoHttp.SetUA("live")

	candidate := GetGeneral()
	candidate.Mode = tunnel.Direct
	candidate.IPv6 = false
	candidate.GeodataMode = true
	candidate.GlobalUA = "candidate"

	rollback := temporaryUpdateGeneral(candidate)
	if tunnel.Mode() != tunnel.Rule || resolver.DisableIPv6 {
		t.Errorf("during the parse: mode %s, IPv6 disabled %v; want the live rule mode with IPv6", tunnel.Mode(), resolver.DisableIPv6)
	}
	if !geodata.GeodataMode() || mihomoHttp.UA() != "candidate" {
		t.Errorf("during the parse: geodata mode %v, UA %q; want the candidate's", geodata.GeodataMode(), mihomoHttp.UA())
	}

	rollback()
	if geodata.GeodataMode() || mihomoHttp.UA() != "live" {
		t.Errorf("after the parse: geodata mode %v, UA %q; want the live ones", geodata.GeodataMode(), mihomoHttp.UA())
	}
}
