package schema

import "testing"

// CIS-15 (§6.4.2): a rule's schema fragment, as every schema, is applied
// with draft 2020-12's format assertions: Options asserts idn-email and
// idn-hostname, and semver, which draft 2020-12 doesn't define, is an
// annotation.
func TestV073P20FragmentOptions(t *testing.T) {
	t.Parallel()
	valid := func(format string, v any) bool {
		s := compileOpts(t, Options(), map[string]any{"format": format})
		return s.Validate(v) == nil
	}
	for _, x := range []struct {
		format, yes, no string
		asserted        bool
	}{
		{"idn-email", "jörg@exämple.se", "not an email", true},
		{"idn-hostname", "exämple.se", "-bad-.se", true},
		{"email", "a@example.se", "nope", true},
		{"semver", "1.2.3", "one", false},
	} {
		if !valid(x.format, x.yes) {
			t.Errorf("%s: %q fails", x.format, x.yes)
		}
		if got := !valid(x.format, x.no); got != x.asserted {
			t.Errorf("%s: %q refused %v", x.format, x.no, got)
		}
	}
}
