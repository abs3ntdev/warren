// Example warren plugin in Go: request.block that blocks every name under the configured
// zones and counts hits in warren_plugin_blocked_total. `warren plugin call <name> stats`
// returns the configured zones (control runs on the background instance, separate from the
// hot instances; share state through the kv import if you need it there).
//
// Config: { "zones": ["ads.example", "tracker.test"] }
package main

import (
	"encoding/json"
	"fmt"
	"strings"

	warren "github.com/abs3ntdev/warren/sdk/go"
)

var (
	zones []string
)

const schema = `{"type":"object","additionalProperties":false,"properties":{"zones":{"type":"array","items":{"type":"string"}}}}`

func init() {
	warren.Register(warren.Plugin{
		ConfigSchema: schema,
		Init: func(config string) (warren.Filters, error) {
			var c struct {
				Zones []string `json:"zones"`
			}
			if err := json.Unmarshal([]byte(config), &c); err != nil {
				return warren.Filters{}, fmt.Errorf("config: %w", err)
			}
			for _, z := range c.Zones {
				zones = append(zones, strings.ToLower(strings.TrimSuffix(z, ".")))
			}
			// Only names under these zones ever reach WebAssembly.
			return warren.Filters{Zones: zones}, nil
		},
		Block: func(q warren.Query) warren.BlockAction {
			warren.Counter("blocked", 1)
			return warren.BlockBlock
		},
		// Also publish the zones as a named blocklist (hooks.blocklist) groups can reference.
		FetchBlocklist: func() (warren.ListData, error) {
			var d warren.ListData
			for _, z := range zones {
				d.Entries = append(d.Entries, warren.ListEntry{Domain: z})
			}
			d.Raw = append(d.Raw, warren.RawList{Text: "0.0.0.0 go-raw.test\n", Format: "hosts"})
			return d, nil
		},
		Control: func(method, params string) (string, error) {
			if method != "stats" {
				return "", fmt.Errorf("%w %s", warren.ErrUnknownMethod, method)
			}
			b, _ := json.Marshal(map[string]any{"zones": zones})
			return string(b), nil
		},
	})
}

func main() {}
