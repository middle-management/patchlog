package schema

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/middle-management/patchlog/internal/jsv"
	"github.com/middle-management/patchlog/internal/pattern"
	"golang.org/x/net/idna"
)

// formats2020 is the format set draft 2020-12 defines. A schema naming
// any other is invalid, as an unknown keyword is (§6.2 step 5, §6.5),
// whenever it was stored (§6.1).
var formats2020 = map[string]bool{}

func init() {
	for _, f := range []string{
		"date-time", "date", "time", "duration", "email", "idn-email", "hostname", "idn-hostname",
		"ipv4", "ipv6", "uri", "uri-reference", "iri", "iri-reference", "uuid", "uri-template",
		"json-pointer", "relative-json-pointer", "regex",
	} {
		formats2020[f] = true
	}
}

// IsFormat reports whether s is a format draft 2020-12 defines, one a
// schema may name (§6.2 step 5).
func IsFormat(s string) bool { return formats2020[s] }

// idnFormats are the two formats of draft 2020-12 the validator
// (internal/jsv) leaves to its caller.
var idnFormats = map[string]func(string) bool{
	"idn-email":    func(s string) bool { return validateIDNEmail(s) == nil },
	"idn-hostname": func(s string) bool { return validateIDNHostname(s) == nil },
}

// Options are the validator options every schema compiles with (§6.1,
// §6.2 step 5): draft 2020-12, format assertions on, exactly its format
// set, idn-email and idn-hostname by RFC 5890 without UTS 46 mapping, and
// patterns read as §6.6 says (CompileRegexp). A rule's schema fragment
// (§6.4.2) compiles with them too. The caller sets Load.
func Options() jsv.Options {
	o := jsv.Options{
		AssertFormat: true,
		Formats:      map[string]func(string) bool{},
		Regexp: func(s string) (jsv.Matcher, error) {
			re, err := CompileRegexp(s)
			if err != nil {
				return nil, err
			}
			return re, nil
		},
	}
	for name, f := range idnFormats {
		o.Formats[name] = f
	}
	return o
}

// CompileRegexp compiles a schema's pattern s as §6.6 reads it: RE2, with
// \uXXXX read as \x{XXXX} (pattern.Translate), a lone surrogate, or one
// written \x{…}, refused.
func CompileRegexp(s string) (*regexp.Regexp, error) { return pattern.Compile(s) }

// idnHost checks host names as RFC 5890 defines them, without UTS 46
// mapping (§6.2 step 5): IDNA2008's registration rules (RFC 5891 §4),
// which refuse any code point UTS 46 would map (an uppercase or fullwidth
// letter in a U-label), with the Bidi rule (RFC 5893), CONTEXTJ and DNS's
// lengths. The profile leaves out RFC 5892's CONTEXTO rules, which
// contextO checks after it.
var idnHost = idna.New(idna.ValidateForRegistration())

// validateIDNHostname asserts idn-hostname: a host name of labels that are
// each a U-label or an A-label (RFC 5890 §2.3.2.1), checked as they are,
// never mapped first, or an NR-LDH label (§2.3.1). An all-ASCII label is
// judged as LDH, case-insensitively as DNS compares it, so EXAMPLE.com
// passes as example.com does, and an A-label in any case must decode to a
// valid U-label; a label with any other code point must be a U-label as
// written.
func validateIDNHostname(s string) error {
	f := foldLDH(s)
	if _, err := idnHost.ToASCII(f); err != nil {
		return fmt.Errorf("%v", err)
	}
	u, err := idnHost.ToUnicode(f)
	if err != nil {
		return fmt.Errorf("%v", err)
	}
	for _, l := range strings.Split(u, ".") {
		if err := contextO(l); err != nil {
			return err
		}
	}
	return nil
}

// contextO checks a U-label against RFC 5892 Appendix A's CONTEXTO rules,
// part of a U-label's validity (RFC 5891 §4.2.3.3, §5.4): a MIDDLE DOT
// between two l, a GREEK KERAIA before a Greek letter, a HEBREW GERESH or
// GERSHAYIM after a Hebrew one, a KATAKANA MIDDLE DOT in a label with a
// Hiragana, Katakana or Han character, and Arabic-Indic digits not mixed
// with extended ones.
func contextO(label string) error {
	rs := []rune(label)
	at := func(i int) rune {
		if i < 0 || i >= len(rs) {
			return -1
		}
		return rs[i]
	}
	var arabic, extended, kana bool
	for _, r := range rs {
		switch {
		case r >= 0x0660 && r <= 0x0669:
			arabic = true
		case r >= 0x06F0 && r <= 0x06F9:
			extended = true
		case unicode.In(r, unicode.Hiragana, unicode.Katakana, unicode.Han):
			kana = true
		}
	}
	for i, r := range rs {
		ok := true
		switch r {
		case 0x00B7:
			ok = at(i-1) == 'l' && at(i+1) == 'l'
		case 0x0375:
			ok = at(i+1) >= 0 && unicode.Is(unicode.Greek, at(i+1))
		case 0x05F3, 0x05F4:
			ok = at(i-1) >= 0 && unicode.Is(unicode.Hebrew, at(i-1))
		case 0x30FB:
			ok = kana
		}
		if !ok {
			return fmt.Errorf("idna: %+q in label %q breaks its CONTEXTO rule (RFC 5892)", r, label)
		}
	}
	if arabic && extended {
		return fmt.Errorf("idna: label %q mixes Arabic-Indic and extended Arabic-Indic digits (RFC 5892)", label)
	}
	return nil
}

// foldLDH returns s with each all-ASCII label in lowercase, the case LDH
// labels are compared in (RFC 5890 §2.3.1); labels holding anything else
// are left as written, for the registration rules to judge unmapped.
func foldLDH(s string) string {
	labels := strings.Split(s, ".")
	changed := false
	for i, l := range labels {
		if isASCII(l) && strings.ToLower(l) != l {
			labels[i], changed = strings.ToLower(l), true
		}
	}
	if !changed {
		return s
	}
	return strings.Join(labels, ".")
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// validateIDNEmail asserts idn-email (RFC 6531): an address whose local
// part may hold UTF-8 beyond ASCII, at an internationalised host name or
// an address literal.
func validateIDNEmail(s string) error {
	at := strings.LastIndexByte(s, '@')
	if at == -1 {
		return fmt.Errorf("missing @")
	}
	local, domain := s[:at], s[at+1:]
	if local == "" {
		return fmt.Errorf("empty local part")
	}
	if len(local) > 64 {
		return fmt.Errorf("local part more than 64 octets long")
	}
	if !utf8.ValidString(local) {
		return fmt.Errorf("local part is not UTF-8")
	}
	if len(local) > 1 && strings.HasPrefix(local, `"`) && strings.HasSuffix(local, `"`) {
		for _, ch := range local[1 : len(local)-1] {
			if ch == '\\' || ch == '"' || ch < 0x20 || ch == 0x7f {
				return fmt.Errorf("invalid character %q in quoted local part", ch)
			}
		}
	} else {
		if strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") || strings.Contains(local, "..") {
			return fmt.Errorf("misplaced dot in local part")
		}
		for _, ch := range local {
			switch {
			case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z', ch >= '0' && ch <= '9':
			case strings.ContainsRune(".!#$%&'*+-/=?^_`{|}~", ch):
			case ch >= 0x80 && !unicode.IsControl(ch): // UTF8-non-ascii (RFC 6531 §3.3)
			default:
				return fmt.Errorf("invalid character %q", ch)
			}
		}
	}
	if lit, ok := strings.CutPrefix(domain, "["); ok {
		lit, ok = strings.CutSuffix(lit, "]")
		if !ok {
			return fmt.Errorf("unclosed address literal")
		}
		v6, isV6 := strings.CutPrefix(lit, "IPv6:")
		a, err := netip.ParseAddr(v6)
		if err != nil || a.Zone() != "" || a.Is4() == isV6 {
			return fmt.Errorf("invalid address literal %q", lit)
		}
		return nil
	}
	if err := validateIDNHostname(domain); err != nil {
		return fmt.Errorf("invalid domain: %v", err)
	}
	return nil
}
