package wgtypes

import (
	"fmt"
	"strconv"
	"strings"
)

// Uint32Range is an inclusive range of unsigned 32-bit integers.
//
// AmneziaWG accepts ranges in either "min-max" or single-value "value"
// form. A single value is represented by equal Min and Max fields.
type Uint32Range struct {
	Min uint32
	Max uint32
}

// NewUint32Range constructs an inclusive range from min to max.
func NewUint32Range(min, max uint32) (Uint32Range, error) {
	if max < min {
		return Uint32Range{}, fmt.Errorf("wgtypes: invalid uint32 range: %d-%d", min, max)
	}

	return Uint32Range{Min: min, Max: max}, nil
}

// ParseUint32Range parses an inclusive range in "min-max" or "value" form.
func ParseUint32Range(s string) (Uint32Range, error) {
	minText, maxText, ranged := strings.Cut(s, "-")
	if minText == "" || (ranged && (maxText == "" || strings.Contains(maxText, "-"))) {
		return Uint32Range{}, fmt.Errorf("wgtypes: invalid uint32 range: %q", s)
	}

	min, err := strconv.ParseUint(minText, 10, 32)
	if err != nil {
		return Uint32Range{}, fmt.Errorf("wgtypes: invalid uint32 range %q: %v", s, err)
	}

	max := min
	if ranged {
		max, err = strconv.ParseUint(maxText, 10, 32)
		if err != nil {
			return Uint32Range{}, fmt.Errorf("wgtypes: invalid uint32 range %q: %v", s, err)
		}
	}

	return NewUint32Range(uint32(min), uint32(max))
}

// String formats r in the form understood by AmneziaWG.
func (r Uint32Range) String() string {
	if r.Min == r.Max {
		return strconv.FormatUint(uint64(r.Min), 10)
	}

	return fmt.Sprintf("%d-%d", r.Min, r.Max)
}

// Valid reports whether r is ordered from its minimum to its maximum.
func (r Uint32Range) Valid() bool { return r.Min <= r.Max }

// An AmneziaWG contains the AmneziaWG-specific state of a Device.
//
// Jc, Jmin, Jmax, S1-S4, H1-H4, and I1-I5 use the names from the
// AmneziaWG configuration format. Ranged fields are inclusive.
type AmneziaWG struct {
	Jc, Jmin, Jmax     uint16
	S1, S2, S3, S4     uint16
	H1, H2, H3, H4     Uint32Range
	I1, I2, I3, I4, I5 string

	HeaderProtectionKey    Key
	ContentPaddingAddition Uint32Range
	RekeyAfterTime         Uint32Range
	RekeyTimeout           Uint32Range
	RejectAfterTime        Uint32Range
	KeepaliveTimeout       Uint32Range
	MaxHandshakeAttempts   Uint32Range

	// RandomTrailers reports whether random packet trailers are enabled (v3.1+).
	RandomTrailers bool

	// DisableCookies reports whether cookie replies are disabled (v3.1+).
	DisableCookies bool
}

// An AmneziaWGConfig is an incremental AmneziaWG device configuration.
// Only non-nil fields are applied.
type AmneziaWGConfig struct {
	Jc, Jmin, Jmax     *uint16
	S1, S2, S3, S4     *uint16
	H1, H2, H3, H4     *Uint32Range
	I1, I2, I3, I4, I5 *string

	HeaderProtectionKey    *Key
	ContentPaddingAddition *Uint32Range
	RekeyAfterTime         *Uint32Range
	RekeyTimeout           *Uint32Range
	RejectAfterTime        *Uint32Range
	KeepaliveTimeout       *Uint32Range
	MaxHandshakeAttempts   *Uint32Range

	// RandomTrailers enables random packet trailers on AmneziaWG v3.1+.
	RandomTrailers *bool

	// DisableCookies disables cookie replies on AmneziaWG v3.1+.
	DisableCookies *bool
}
