//go:build linux
// +build linux

package wglinux

const (
	amneziaWGGenlName    = "amneziawg"
	amneziaWGGenlVersion = 3
	amneziaWGKind        = "amneziawg"
)

// AmneziaWG device attributes. These values follow the public UAPI from
// the AmneziaWG Linux kernel module. They are not part of x/sys/unix.
const (
	amneziaWGDeviceAJc uint16 = iota + 9
	amneziaWGDeviceAJmin
	amneziaWGDeviceAJmax
	amneziaWGDeviceAS1
	amneziaWGDeviceAS2
	amneziaWGDeviceAH1
	amneziaWGDeviceAH2
	amneziaWGDeviceAH3
	amneziaWGDeviceAH4
	amneziaWGDeviceAPeer
	amneziaWGDeviceAS3
	amneziaWGDeviceAS4
	amneziaWGDeviceAI1
	amneziaWGDeviceAI2
	amneziaWGDeviceAI3
	amneziaWGDeviceAI4
	amneziaWGDeviceAI5
	amneziaWGDeviceAHeaderProtectionKey
	amneziaWGDeviceAContentPaddingAddition
	amneziaWGDeviceARekeyAfterTime
	amneziaWGDeviceARekeyTimeout
	amneziaWGDeviceARejectAfterTime
	amneziaWGDeviceAKeepaliveTimeout
	amneziaWGDeviceAMaxHandshakeAttempts
	// AmneziaWG v3.1 still uses generic netlink version 3.
	amneziaWGDeviceARandomTrailers
	amneziaWGDeviceADisableCookies
)

type protocol struct {
	familyName string
	kind       string
	amneziaWG  bool
}

var (
	wireGuardProtocol = protocol{
		familyName: "wireguard",
		kind:       wgKind,
	}
	amneziaWGProtocol = protocol{
		familyName: amneziaWGGenlName,
		kind:       amneziaWGKind,
		amneziaWG:  true,
	}
)
