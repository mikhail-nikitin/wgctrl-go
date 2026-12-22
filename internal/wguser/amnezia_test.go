package wguser

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestWriteConfigAmneziaWG(t *testing.T) {
	u16 := func(v uint16) *uint16 { return &v }
	rangePtr := func(min, max uint32) *wgtypes.Uint32Range {
		return &wgtypes.Uint32Range{Min: min, Max: max}
	}
	stringPtr := func(v string) *string { return &v }

	var key wgtypes.Key
	for i := range key {
		key[i] = byte(i)
	}

	cfg := wgtypes.Config{
		AmneziaWG: &wgtypes.AmneziaWGConfig{
			Jc:                     u16(4),
			Jmin:                   u16(40),
			Jmax:                   u16(80),
			S1:                     u16(12),
			S2:                     u16(13),
			S3:                     u16(14),
			S4:                     u16(15),
			H1:                     rangePtr(100, 110),
			H2:                     rangePtr(200, 210),
			H3:                     rangePtr(300, 310),
			H4:                     rangePtr(400, 410),
			I1:                     stringPtr("<r 8>"),
			I2:                     stringPtr("<rd 4><t>"),
			I3:                     stringPtr(""),
			HeaderProtectionKey:    &key,
			ContentPaddingAddition: rangePtr(20, 30),
			RekeyAfterTime:         rangePtr(100, 120),
			RekeyTimeout:           rangePtr(5, 7),
			RejectAfterTime:        rangePtr(180, 200),
			KeepaliveTimeout:       rangePtr(10, 15),
			MaxHandshakeAttempts:   rangePtr(3, 5),
		},
		Peers: []wgtypes.PeerConfig{{
			PersistentKeepaliveIntervalRange: rangePtr(20, 25),
		}},
	}

	var buf bytes.Buffer
	if err := writeConfig(&buf, cfg); err != nil {
		t.Fatalf("failed to write config: %v", err)
	}

	const want = `jc=4
jmin=40
jmax=80
s1=12
s2=13
s3=14
s4=15
h1=100-110
h2=200-210
h3=300-310
h4=400-410
i1=<r 8>
i2=<rd 4><t>
i3=
header_protection_key=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
content_padding_addition=20-30
rekey_after_time=100-120
rekey_timeout=5-7
reject_after_time=180-200
keepalive_timeout=10-15
max_handshake_attempts=3-5
public_key=0000000000000000000000000000000000000000000000000000000000000000
persistent_keepalive_interval=20-25
`
	if diff := cmp.Diff(want, buf.String()); diff != "" {
		t.Fatalf("unexpected AmneziaWG config (-want +got):\n%s", diff)
	}
}

func TestAmneziaWG31Flags(t *testing.T) {
	on, off := true, false
	tests := []struct {
		cfg  wgtypes.AmneziaWGConfig
		wire string
		want wgtypes.AmneziaWG
	}{
		{
			cfg:  wgtypes.AmneziaWGConfig{RandomTrailers: &on},
			wire: "random_trailers=1\n",
			want: wgtypes.AmneziaWG{RandomTrailers: true},
		},
		{
			cfg:  wgtypes.AmneziaWGConfig{DisableCookies: &on},
			wire: "disable_cookies=1\n",
			want: wgtypes.AmneziaWG{DisableCookies: true},
		},
		{
			cfg:  wgtypes.AmneziaWGConfig{RandomTrailers: &off, DisableCookies: &off},
			wire: "random_trailers=0\ndisable_cookies=0\n",
		},
	}
	for _, tt := range tests {
		var buf bytes.Buffer
		if err := writeConfig(&buf, wgtypes.Config{AmneziaWG: &tt.cfg}); err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(tt.wire, buf.String()); diff != "" {
			t.Fatalf("unexpected userspace config (-want +got):\n%s", diff)
		}

		d, err := parseDevice(&buf)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(&tt.want, d.AmneziaWG); diff != "" {
			t.Fatalf("unexpected AmneziaWG state (-want +got):\n%s", diff)
		}
	}
}

func TestParseAmneziaWGInvalidBool(t *testing.T) {
	for _, input := range []string{"random_trailers=2", "disable_cookies=invalid"} {
		if _, err := parseDevice(strings.NewReader(input)); err == nil {
			t.Errorf("accepted invalid setting %q", input)
		}
	}
}

func TestWriteConfigAmneziaWGInvalidRange(t *testing.T) {
	r := wgtypes.Uint32Range{Min: 2, Max: 1}
	err := writeConfig(&bytes.Buffer{}, wgtypes.Config{
		AmneziaWG: &wgtypes.AmneziaWGConfig{H1: &r},
	})
	if err == nil {
		t.Fatal("expected an error, but none occurred")
	}
}

func TestParseDeviceAmneziaWG(t *testing.T) {
	const input = `jc=4
jmin=40
jmax=80
s1=12
s2=13
s3=14
s4=15
h1=100-110
h2=200-210
h3=300-310
h4=400-410
i1=<r 8>
i2=<rd 4><t>
header_protection_key=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
content_padding_addition=20-30
rekey_after_time=100-120
rekey_timeout=5-7
reject_after_time=180-200
keepalive_timeout=10-15
max_handshake_attempts=3-5
public_key=0000000000000000000000000000000000000000000000000000000000000000
persistent_keepalive_interval=20-25
errno=0

`

	d, err := parseDevice(strings.NewReader(input))
	if err != nil {
		t.Fatalf("failed to parse device: %v", err)
	}
	if d.AmneziaWG == nil {
		t.Fatal("expected AmneziaWG device state")
	}

	want := &wgtypes.AmneziaWG{
		Jc: 4, Jmin: 40, Jmax: 80,
		S1: 12, S2: 13, S3: 14, S4: 15,
		H1: wgtypes.Uint32Range{Min: 100, Max: 110},
		H2: wgtypes.Uint32Range{Min: 200, Max: 210},
		H3: wgtypes.Uint32Range{Min: 300, Max: 310},
		H4: wgtypes.Uint32Range{Min: 400, Max: 410},
		I1: "<r 8>", I2: "<rd 4><t>",
		ContentPaddingAddition: wgtypes.Uint32Range{Min: 20, Max: 30},
		RekeyAfterTime:         wgtypes.Uint32Range{Min: 100, Max: 120},
		RekeyTimeout:           wgtypes.Uint32Range{Min: 5, Max: 7},
		RejectAfterTime:        wgtypes.Uint32Range{Min: 180, Max: 200},
		KeepaliveTimeout:       wgtypes.Uint32Range{Min: 10, Max: 15},
		MaxHandshakeAttempts:   wgtypes.Uint32Range{Min: 3, Max: 5},
	}
	for i := range want.HeaderProtectionKey {
		want.HeaderProtectionKey[i] = byte(i)
	}
	if diff := cmp.Diff(want, d.AmneziaWG); diff != "" {
		t.Fatalf("unexpected AmneziaWG device (-want +got):\n%s", diff)
	}

	if len(d.Peers) != 1 {
		t.Fatalf("unexpected peer count: %d", len(d.Peers))
	}
	if diff := cmp.Diff(wgtypes.Uint32Range{Min: 20, Max: 25}, d.Peers[0].PersistentKeepaliveIntervalRange); diff != "" {
		t.Fatalf("unexpected persistent keepalive range (-want +got):\n%s", diff)
	}
	if got, want := d.Peers[0].PersistentKeepaliveInterval, 20*time.Second; got != want {
		t.Fatalf("unexpected compatibility keepalive: want: %s, got: %s", want, got)
	}
}
