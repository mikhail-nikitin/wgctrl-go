package wginternal

import (
	"errors"
	"io"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// ErrReadOnly indicates that the driver backing a device is read-only. It is
// a sentinel value used in integration tests.
// TODO(mdlayher): consider exposing in API.
var ErrReadOnly = errors.New("driver is read-only")

// A Client is a type which can control a WireGuard device.
type Client interface {
	io.Closer
	Devices() ([]*wgtypes.Device, error)
	Device(name string) (*wgtypes.Device, error)
	ConfigureDevice(name string, cfg wgtypes.Config) error
}

// RequiresAmneziaWG reports whether cfg contains settings that only an
// AmneziaWG device can apply.
func RequiresAmneziaWG(cfg wgtypes.Config) bool {
	if cfg.AmneziaWG != nil {
		return true
	}

	for _, p := range cfg.Peers {
		if p.PersistentKeepaliveIntervalRange != nil {
			return true
		}
	}

	return false
}

// BoolToUint8 encodes a boolean as 0 or 1 for the AmneziaWG protocols.
func BoolToUint8(b bool) uint8 {
	if b {
		return 1
	}
	return 0
}
