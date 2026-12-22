//go:build linux
// +build linux

package wglinux

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/mdlayher/genetlink"
	"github.com/mdlayher/genetlink/genltest"
	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nlenc"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestAmneziaWGClientV3(t *testing.T) {
	var configured bool
	family := genetlink.Family{
		ID:      familyID,
		Version: amneziaWGGenlVersion,
		Name:    amneziaWGGenlName,
	}
	conn := genltest.Dial(genltest.ServeFamily(family, func(greq genetlink.Message, _ netlink.Message) ([]genetlink.Message, error) {
		configured = true
		if got, want := greq.Header.Command, uint8(unix.WG_CMD_SET_DEVICE); got != want {
			t.Fatalf("unexpected command: want: %d, got: %d", want, got)
		}
		if got, want := greq.Header.Version, uint8(amneziaWGGenlVersion); got != want {
			t.Fatalf("unexpected version: want: %d, got: %d", want, got)
		}

		return []genetlink.Message{{}}, nil
	}))

	c, ok, err := initClientProtocol(conn, amneziaWGProtocol)
	if err != nil {
		t.Fatalf("failed to open AmneziaWG client: %v", err)
	}
	if !ok {
		t.Fatal("the AmneziaWG generic netlink API was not available")
	}
	defer c.Close()

	if err := c.ConfigureDevice(okName, wgtypes.Config{AmneziaWG: &wgtypes.AmneziaWGConfig{}}); err != nil {
		t.Fatalf("failed to configure AmneziaWG device: %v", err)
	}
	if !configured {
		t.Fatal("expected an AmneziaWG generic netlink request")
	}
}

func TestWireGuardClientRejectsAmneziaWGConfig(t *testing.T) {
	c := testClient(t, func(_ genetlink.Message, _ netlink.Message) ([]genetlink.Message, error) {
		panic("ordinary WireGuard client must not send AmneziaWG settings")
	})
	defer c.Close()

	err := c.ConfigureDevice(okName, wgtypes.Config{AmneziaWG: &wgtypes.AmneziaWGConfig{}})
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected not-exist routing error, but got: %v", err)
	}
}

func TestAmneziaWGConfigAttrsV3(t *testing.T) {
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

	b, err := configAttrsProtocol(okName, cfg, true, amneziaWGGenlVersion)
	if err != nil {
		t.Fatalf("failed to encode config: %v", err)
	}
	got, err := netlink.UnmarshalAttributes(b)
	if err != nil {
		t.Fatalf("failed to decode config attributes: %v", err)
	}

	want := []netlink.Attribute{
		{Type: unix.WGDEVICE_A_IFNAME, Data: nlenc.Bytes(okName)},
		{Type: amneziaWGDeviceAJc, Data: nlenc.Uint16Bytes(4)},
		{Type: amneziaWGDeviceAJmin, Data: nlenc.Uint16Bytes(40)},
		{Type: amneziaWGDeviceAJmax, Data: nlenc.Uint16Bytes(80)},
		{Type: amneziaWGDeviceAS1, Data: nlenc.Uint16Bytes(12)},
		{Type: amneziaWGDeviceAS2, Data: nlenc.Uint16Bytes(13)},
		{Type: amneziaWGDeviceAS3, Data: nlenc.Uint16Bytes(14)},
		{Type: amneziaWGDeviceAS4, Data: nlenc.Uint16Bytes(15)},
		{Type: amneziaWGDeviceAH1, Data: nlenc.Uint64Bytes(uint64(110)<<32 | 100)},
		{Type: amneziaWGDeviceAH2, Data: nlenc.Uint64Bytes(uint64(210)<<32 | 200)},
		{Type: amneziaWGDeviceAH3, Data: nlenc.Uint64Bytes(uint64(310)<<32 | 300)},
		{Type: amneziaWGDeviceAH4, Data: nlenc.Uint64Bytes(uint64(410)<<32 | 400)},
		{Type: amneziaWGDeviceAI1, Data: nlenc.Bytes("<r 8>")},
		{Type: amneziaWGDeviceAI2, Data: nlenc.Bytes("<rd 4><t>")},
		{Type: amneziaWGDeviceAI3, Data: nlenc.Bytes("")},
		{Type: amneziaWGDeviceAHeaderProtectionKey, Data: key[:]},
		{Type: amneziaWGDeviceAContentPaddingAddition, Data: nlenc.Uint32Bytes(uint32(30)<<16 | 20)},
		{Type: amneziaWGDeviceARekeyAfterTime, Data: nlenc.Uint32Bytes(uint32(120)<<16 | 100)},
		{Type: amneziaWGDeviceARekeyTimeout, Data: nlenc.Uint32Bytes(uint32(7)<<16 | 5)},
		{Type: amneziaWGDeviceARejectAfterTime, Data: nlenc.Uint32Bytes(uint32(200)<<16 | 180)},
		{Type: amneziaWGDeviceAKeepaliveTimeout, Data: nlenc.Uint32Bytes(uint32(15)<<16 | 10)},
		{Type: amneziaWGDeviceAMaxHandshakeAttempts, Data: nlenc.Uint32Bytes(uint32(5)<<16 | 3)},
		{
			Type: netlink.Nested | unix.WGDEVICE_A_PEERS,
			Data: m(netlink.Attribute{
				Type: netlink.Nested,
				Data: m(
					netlink.Attribute{Type: unix.WGPEER_A_PUBLIC_KEY, Data: make([]byte, wgtypes.KeyLen)},
					netlink.Attribute{Type: unix.WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, Data: nlenc.Uint32Bytes(uint32(25)<<16 | 20)},
				),
			}),
		},
	}

	if diff := diffAttrs(want, got); diff != "" {
		t.Fatalf("unexpected AmneziaWG v3 attributes (-want +got):\n%s", diff)
	}
}

func TestParseAmneziaWGDeviceV3(t *testing.T) {
	var key wgtypes.Key
	for i := range key {
		key[i] = byte(i)
	}

	data := m(
		netlink.Attribute{Type: unix.WGDEVICE_A_IFNAME, Data: nlenc.Bytes(okName)},
		netlink.Attribute{Type: amneziaWGDeviceAJc, Data: nlenc.Uint16Bytes(4)},
		netlink.Attribute{Type: amneziaWGDeviceAJmin, Data: nlenc.Uint16Bytes(40)},
		netlink.Attribute{Type: amneziaWGDeviceAJmax, Data: nlenc.Uint16Bytes(80)},
		netlink.Attribute{Type: amneziaWGDeviceAS1, Data: nlenc.Uint16Bytes(12)},
		netlink.Attribute{Type: amneziaWGDeviceAS2, Data: nlenc.Uint16Bytes(13)},
		netlink.Attribute{Type: amneziaWGDeviceAS3, Data: nlenc.Uint16Bytes(14)},
		netlink.Attribute{Type: amneziaWGDeviceAS4, Data: nlenc.Uint16Bytes(15)},
		netlink.Attribute{Type: amneziaWGDeviceAH1, Data: nlenc.Uint64Bytes(uint64(110)<<32 | 100)},
		netlink.Attribute{Type: amneziaWGDeviceAH2, Data: nlenc.Uint64Bytes(uint64(210)<<32 | 200)},
		netlink.Attribute{Type: amneziaWGDeviceAH3, Data: nlenc.Uint64Bytes(uint64(310)<<32 | 300)},
		netlink.Attribute{Type: amneziaWGDeviceAH4, Data: nlenc.Uint64Bytes(uint64(410)<<32 | 400)},
		netlink.Attribute{Type: amneziaWGDeviceAI1, Data: nlenc.Bytes("<r 8>")},
		netlink.Attribute{Type: amneziaWGDeviceAI2, Data: nlenc.Bytes("<rd 4><t>")},
		netlink.Attribute{Type: amneziaWGDeviceAHeaderProtectionKey, Data: key[:]},
		netlink.Attribute{Type: amneziaWGDeviceAContentPaddingAddition, Data: nlenc.Uint32Bytes(uint32(30)<<16 | 20)},
		netlink.Attribute{Type: amneziaWGDeviceARekeyAfterTime, Data: nlenc.Uint32Bytes(uint32(120)<<16 | 100)},
		netlink.Attribute{Type: amneziaWGDeviceARekeyTimeout, Data: nlenc.Uint32Bytes(uint32(7)<<16 | 5)},
		netlink.Attribute{Type: amneziaWGDeviceARejectAfterTime, Data: nlenc.Uint32Bytes(uint32(200)<<16 | 180)},
		netlink.Attribute{Type: amneziaWGDeviceAKeepaliveTimeout, Data: nlenc.Uint32Bytes(uint32(15)<<16 | 10)},
		netlink.Attribute{Type: amneziaWGDeviceAMaxHandshakeAttempts, Data: nlenc.Uint32Bytes(uint32(5)<<16 | 3)},
		netlink.Attribute{
			Type: unix.WGDEVICE_A_PEERS,
			Data: m(netlink.Attribute{
				Type: 0,
				Data: m(
					netlink.Attribute{Type: unix.WGPEER_A_PUBLIC_KEY, Data: make([]byte, wgtypes.KeyLen)},
					netlink.Attribute{Type: unix.WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, Data: nlenc.Uint32Bytes(uint32(25)<<16 | 20)},
				),
			}),
		},
	)

	got, err := parseDeviceProtocol([]genetlink.Message{{Data: data}}, true, amneziaWGGenlVersion)
	if err != nil {
		t.Fatalf("failed to parse device: %v", err)
	}
	want := &wgtypes.Device{
		Name: okName,
		Type: wgtypes.LinuxKernel,
		AmneziaWG: &wgtypes.AmneziaWG{
			Jc: 4, Jmin: 40, Jmax: 80,
			S1: 12, S2: 13, S3: 14, S4: 15,
			H1:                     wgtypes.Uint32Range{Min: 100, Max: 110},
			H2:                     wgtypes.Uint32Range{Min: 200, Max: 210},
			H3:                     wgtypes.Uint32Range{Min: 300, Max: 310},
			H4:                     wgtypes.Uint32Range{Min: 400, Max: 410},
			I1:                     "<r 8>",
			I2:                     "<rd 4><t>",
			HeaderProtectionKey:    key,
			ContentPaddingAddition: wgtypes.Uint32Range{Min: 20, Max: 30},
			RekeyAfterTime:         wgtypes.Uint32Range{Min: 100, Max: 120},
			RekeyTimeout:           wgtypes.Uint32Range{Min: 5, Max: 7},
			RejectAfterTime:        wgtypes.Uint32Range{Min: 180, Max: 200},
			KeepaliveTimeout:       wgtypes.Uint32Range{Min: 10, Max: 15},
			MaxHandshakeAttempts:   wgtypes.Uint32Range{Min: 3, Max: 5},
		},
		Peers: []wgtypes.Peer{{
			PersistentKeepaliveInterval:      20 * time.Second,
			PersistentKeepaliveIntervalRange: wgtypes.Uint32Range{Min: 20, Max: 25},
		}},
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("unexpected AmneziaWG v3 device (-want +got):\n%s", diff)
	}
}

func TestAmneziaWG31Flags(t *testing.T) {
	on, off := true, false
	tests := []struct {
		name  string
		cfg   wgtypes.AmneziaWGConfig
		attrs []netlink.Attribute
		want  wgtypes.AmneziaWG
	}{
		{
			name:  "random trailers only",
			cfg:   wgtypes.AmneziaWGConfig{RandomTrailers: &on},
			attrs: []netlink.Attribute{{Type: 33, Data: []byte{1}}},
			want:  wgtypes.AmneziaWG{RandomTrailers: true},
		},
		{
			name:  "disable cookies only",
			cfg:   wgtypes.AmneziaWGConfig{DisableCookies: &on},
			attrs: []netlink.Attribute{{Type: 34, Data: []byte{1}}},
			want:  wgtypes.AmneziaWG{DisableCookies: true},
		},
		{
			name: "clear both",
			cfg:  wgtypes.AmneziaWGConfig{RandomTrailers: &off, DisableCookies: &off},
			attrs: []netlink.Attribute{
				{Type: 33, Data: []byte{0}},
				{Type: 34, Data: []byte{0}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := wgtypes.Config{AmneziaWG: &tt.cfg}
			b, err := configAttrsProtocol(okName, cfg, true, 3)
			if err != nil {
				t.Fatal(err)
			}
			// Check the attribute IDs and widths against the kernel UAPI.
			want := append([]netlink.Attribute{{Type: unix.WGDEVICE_A_IFNAME, Data: nlenc.Bytes(okName)}}, tt.attrs...)
			if diff := cmp.Diff(m(want...), b); diff != "" {
				t.Fatalf("unexpected netlink payload (-want +got):\n%s", diff)
			}

			d, err := parseDeviceProtocol([]genetlink.Message{{Data: b}}, true, 3)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(&tt.want, d.AmneziaWG); diff != "" {
				t.Fatalf("unexpected AmneziaWG state (-want +got):\n%s", diff)
			}

			if _, err := configAttrsProtocol(okName, cfg, true, 2); err == nil {
				t.Fatal("accepted v3.1 flags on generic netlink version 2")
			}
		})
	}
}

func TestAmneziaWGKernelRangeValidation(t *testing.T) {
	tests := []struct {
		name string
		cfg  wgtypes.AmneziaWGConfig
	}{
		{
			name: "descending header range",
			cfg: wgtypes.AmneziaWGConfig{
				H1: &wgtypes.Uint32Range{Min: 2, Max: 1},
			},
		},
		{
			name: "timing exceeds uint16",
			cfg: wgtypes.AmneziaWGConfig{
				RekeyAfterTime: &wgtypes.Uint32Range{Min: 1, Max: 65536},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := configAttrsProtocol(okName, wgtypes.Config{AmneziaWG: &tt.cfg}, true, amneziaWGGenlVersion)
			if err == nil {
				t.Fatal("expected an error, but none occurred")
			}
		})
	}
}
