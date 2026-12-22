package wguser

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.zx2c4.com/wireguard/wgctrl/internal/wginternal"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// configureDevice configures a device specified by its path.
func (c *Client) configureDevice(device string, cfg wgtypes.Config) error {
	conn, err := c.dial(device)
	if err != nil {
		return err
	}
	defer conn.Close()

	// Start with set command.
	var buf bytes.Buffer
	buf.WriteString("set=1\n")

	// Add any necessary configuration from cfg, then finish with an empty line.
	if err := writeConfig(&buf, cfg); err != nil {
		return err
	}
	buf.WriteString("\n")

	// Apply configuration for the device and then check the error number.
	if _, err := io.Copy(conn, &buf); err != nil {
		return err
	}

	res := make([]byte, 32)
	n, err := conn.Read(res)
	if err != nil {
		return err
	}

	// errno=0 indicates success, anything else returns an error number that
	// matches definitions from errno.h.
	str := strings.TrimSpace(string(res[:n]))
	if str != "errno=0" {
		// TODO(mdlayher): return actual errno on Linux?
		return os.NewSyscallError("read", fmt.Errorf("wguser: %s", str))
	}

	return nil
}

// writeConfig writes textual configuration to w as specified by cfg.
func writeConfig(w io.Writer, cfg wgtypes.Config) error {
	if cfg.PrivateKey != nil {
		fmt.Fprintf(w, "private_key=%s\n", hexKey(*cfg.PrivateKey))
	}

	if cfg.ListenPort != nil {
		fmt.Fprintf(w, "listen_port=%d\n", *cfg.ListenPort)
	}

	if cfg.FirewallMark != nil {
		fmt.Fprintf(w, "fwmark=%d\n", *cfg.FirewallMark)
	}

	if cfg.AmneziaWG != nil {
		if err := writeAmneziaWGConfig(w, *cfg.AmneziaWG); err != nil {
			return err
		}
	}

	if cfg.ReplacePeers {
		fmt.Fprintln(w, "replace_peers=true")
	}

	for _, p := range cfg.Peers {
		fmt.Fprintf(w, "public_key=%s\n", hexKey(p.PublicKey))

		if p.Remove {
			fmt.Fprintln(w, "remove=true")
		}

		if p.UpdateOnly {
			fmt.Fprintln(w, "update_only=true")
		}

		if p.PresharedKey != nil {
			fmt.Fprintf(w, "preshared_key=%s\n", hexKey(*p.PresharedKey))
		}

		if p.Endpoint != nil {
			fmt.Fprintf(w, "endpoint=%s\n", p.Endpoint.String())
		}

		if p.PersistentKeepaliveIntervalRange != nil {
			if err := validateRange("persistent_keepalive_interval", *p.PersistentKeepaliveIntervalRange); err != nil {
				return err
			}
			fmt.Fprintf(w, "persistent_keepalive_interval=%s\n", p.PersistentKeepaliveIntervalRange)
		} else if p.PersistentKeepaliveInterval != nil {
			fmt.Fprintf(w, "persistent_keepalive_interval=%d\n", int(p.PersistentKeepaliveInterval.Seconds()))
		}

		if p.ReplaceAllowedIPs {
			fmt.Fprintln(w, "replace_allowed_ips=true")
		}

		for _, ip := range p.AllowedIPs {
			fmt.Fprintf(w, "allowed_ip=%s\n", ip.String())
		}
	}

	return nil
}

func writeAmneziaWGConfig(w io.Writer, cfg wgtypes.AmneziaWGConfig) error {
	uint16Field := func(name string, value *uint16) {
		if value != nil {
			fmt.Fprintf(w, "%s=%d\n", name, *value)
		}
	}
	rangeField := func(name string, value *wgtypes.Uint32Range) error {
		if value == nil {
			return nil
		}
		if err := validateRange(name, *value); err != nil {
			return err
		}

		fmt.Fprintf(w, "%s=%s\n", name, value)
		return nil
	}
	stringField := func(name string, value *string) {
		if value != nil {
			fmt.Fprintf(w, "%s=%s\n", name, *value)
		}
	}

	uint16Field("jc", cfg.Jc)
	uint16Field("jmin", cfg.Jmin)
	uint16Field("jmax", cfg.Jmax)
	uint16Field("s1", cfg.S1)
	uint16Field("s2", cfg.S2)
	uint16Field("s3", cfg.S3)
	uint16Field("s4", cfg.S4)

	for _, field := range []struct {
		name  string
		value *wgtypes.Uint32Range
	}{
		{"h1", cfg.H1},
		{"h2", cfg.H2},
		{"h3", cfg.H3},
		{"h4", cfg.H4},
	} {
		if err := rangeField(field.name, field.value); err != nil {
			return err
		}
	}

	stringField("i1", cfg.I1)
	stringField("i2", cfg.I2)
	stringField("i3", cfg.I3)
	stringField("i4", cfg.I4)
	stringField("i5", cfg.I5)

	if cfg.HeaderProtectionKey != nil {
		fmt.Fprintf(w, "header_protection_key=%s\n", hexKey(*cfg.HeaderProtectionKey))
	}

	for _, field := range []struct {
		name  string
		value *wgtypes.Uint32Range
	}{
		{"content_padding_addition", cfg.ContentPaddingAddition},
		{"rekey_after_time", cfg.RekeyAfterTime},
		{"rekey_timeout", cfg.RekeyTimeout},
		{"reject_after_time", cfg.RejectAfterTime},
		{"keepalive_timeout", cfg.KeepaliveTimeout},
		{"max_handshake_attempts", cfg.MaxHandshakeAttempts},
	} {
		if err := rangeField(field.name, field.value); err != nil {
			return err
		}
	}

	if cfg.RandomTrailers != nil {
		fmt.Fprintf(w, "random_trailers=%d\n", wginternal.BoolToUint8(*cfg.RandomTrailers))
	}
	if cfg.DisableCookies != nil {
		fmt.Fprintf(w, "disable_cookies=%d\n", wginternal.BoolToUint8(*cfg.DisableCookies))
	}

	return nil
}

func validateRange(name string, r wgtypes.Uint32Range) error {
	if !r.Valid() {
		return fmt.Errorf("wguser: invalid %s range: %s", name, r)
	}

	return nil
}

// hexKey encodes a wgtypes.Key into a hexadecimal string.
func hexKey(k wgtypes.Key) string {
	return hex.EncodeToString(k[:])
}
