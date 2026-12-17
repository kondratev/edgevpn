package cmd

import (
	"testing"
	"time"

	"github.com/urfave/cli/v2"
)

// Without the flag the configured interval is zero, which keeps the old
// behavior of re-dialing the bootstrap nodes and the relay-reachable peers
// on every discovery round.
func TestTheDiscoveryRedialIntervalIsZeroByDefault(t *testing.T) {
	runWithFlags(t, func(c *cli.Context) {
		nc := ConfigFromContext(c)
		if nc.Discovery.RedialInterval != 0 {
			t.Errorf("without the flag: RedialInterval %v, want 0", nc.Discovery.RedialInterval)
		}
	})
}

func TestTheDiscoveryRedialIntervalFlagWiresTheInterval(t *testing.T) {
	runWithFlags(t, func(c *cli.Context) {
		nc := ConfigFromContext(c)
		if got := nc.Discovery.RedialInterval; got != time.Hour {
			t.Errorf("with the flag: RedialInterval %v, want 1h", got)
		}
	}, "--discovery-redial-interval", "3600")
}
