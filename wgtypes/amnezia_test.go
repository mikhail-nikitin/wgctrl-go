package wgtypes

import "testing"

func TestParseUint32Range(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want Uint32Range
		ok   bool
	}{
		{name: "single", in: "42", want: Uint32Range{Min: 42, Max: 42}, ok: true},
		{name: "range", in: "10-20", want: Uint32Range{Min: 10, Max: 20}, ok: true},
		{name: "maximum", in: "0-4294967295", want: Uint32Range{Max: ^uint32(0)}, ok: true},
		{name: "empty", in: ""},
		{name: "missing minimum", in: "-1"},
		{name: "missing maximum", in: "1-"},
		{name: "descending", in: "2-1"},
		{name: "too large", in: "4294967296"},
		{name: "multiple separators", in: "1-2-3"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseUint32Range(tt.in)
			if tt.ok && err != nil {
				t.Fatalf("failed to parse range: %v", err)
			}
			if !tt.ok && err == nil {
				t.Fatal("expected an error, but none occurred")
			}
			if got != tt.want {
				t.Fatalf("unexpected range: want: %#v, got: %#v", tt.want, got)
			}
		})
	}
}

func TestUint32RangeString(t *testing.T) {
	tests := []struct {
		r    Uint32Range
		want string
	}{
		{r: Uint32Range{}, want: "0"},
		{r: Uint32Range{Min: 42, Max: 42}, want: "42"},
		{r: Uint32Range{Min: 10, Max: 20}, want: "10-20"},
	}

	for _, tt := range tests {
		if got := tt.r.String(); got != tt.want {
			t.Fatalf("unexpected range string: want: %q, got: %q", tt.want, got)
		}
	}
}
