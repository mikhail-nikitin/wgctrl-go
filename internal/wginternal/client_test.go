package wginternal

import (
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestRequiresAmneziaWG(t *testing.T) {
	r := wgtypes.Uint32Range{Min: 10, Max: 20}

	tests := []struct {
		name string
		cfg  wgtypes.Config
		want bool
	}{
		{name: "WireGuard"},
		{
			name: "device settings",
			cfg: wgtypes.Config{
				AmneziaWG: &wgtypes.AmneziaWGConfig{},
			},
			want: true,
		},
		{
			name: "peer keepalive range",
			cfg: wgtypes.Config{
				Peers: []wgtypes.PeerConfig{{
					PersistentKeepaliveIntervalRange: &r,
				}},
			},
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := RequiresAmneziaWG(tt.cfg); got != tt.want {
				t.Fatalf("unexpected result: want: %t, got: %t", tt.want, got)
			}
		})
	}
}
