// Package altsvc parses Alt-Svc header values (RFC 7838, Section 3).
//
// The parser is strict about syntax but keeps going after a bad entry, so a
// header with one malformed alternative still yields the valid ones. Every
// problem is returned as an Issue: malformed advertisements are findings.
package altsvc

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// DefaultMaxAge is the freshness lifetime when "ma" is absent (RFC 7838 3.1).
const DefaultMaxAge = 86400

// maxDelta caps delta-seconds values (RFC 9111, Section 1.2.2).
const maxDelta = 2147483648

// errTrailingSemicolon marks an alternative that ends in ";" with no
// parameter (h3=":443"; ma=60;). The ABNF does not allow it, but the meaning
// is clear, so the entry is kept and the issue recorded.
var errTrailingSemicolon = errors.New("trailing ';' with no parameter")

// Entry is one alternative service.
type Entry struct {
	ALPN    string            `json:"alpn"`               // decoded protocol-id, e.g. "h3"
	RawALPN string            `json:"raw_alpn,omitempty"` // as written, if it was percent-encoded
	Host    string            `json:"host,omitempty"`     // empty means the origin host
	Port    int               `json:"port"`
	MaxAge  int               `json:"ma"`
	Persist bool              `json:"persist,omitempty"`
	Params  map[string]string `json:"params,omitempty"` // other parameters
}

// Issue describes one syntax problem.
type Issue struct {
	Offset int    `json:"offset"`
	Text   string `json:"text"` // the offending alt-value
	Reason string `json:"reason"`
}

// Result is the outcome of parsing one or more Alt-Svc field values.
type Result struct {
	Clear   bool    `json:"clear,omitempty"`
	Entries []Entry `json:"entries,omitempty"`
	Issues  []Issue `json:"issues,omitempty"`
}

// Malformed reports whether any part of the header failed to parse.
func (r Result) Malformed() bool { return len(r.Issues) > 0 }

// Parse parses the field values of all Alt-Svc header lines in a response.
// Multiple lines are treated as one comma-separated list.
func Parse(values []string) Result {
	return ParseString(strings.Join(values, ","))
}

// ParseString parses a single (possibly combined) Alt-Svc field value.
func ParseString(s string) Result {
	var res Result
	items := splitList(s)
	nonEmpty := 0
	for _, it := range items {
		if strings.TrimSpace(it.text) != "" {
			nonEmpty++
		}
	}
	for _, it := range items {
		text := strings.TrimSpace(it.text)
		if text == "" {
			continue // empty list elements are allowed by the # rule
		}
		if text == "clear" {
			if nonEmpty > 1 {
				res.Issues = append(res.Issues, Issue{it.offset, text, "clear combined with other values"})
				continue
			}
			res.Clear = true
			continue
		}
		e, err := parseAltValue(text)
		if errors.Is(err, errTrailingSemicolon) {
			// Invalid but unambiguous; keep the entry and record the issue.
			res.Issues = append(res.Issues, Issue{it.offset, text, err.Error()})
			res.Entries = append(res.Entries, e)
			continue
		}
		if err != nil {
			res.Issues = append(res.Issues, Issue{it.offset, text, err.Error()})
			continue
		}
		res.Entries = append(res.Entries, e)
	}
	if len(res.Entries) == 0 && !res.Clear && len(res.Issues) == 0 {
		res.Issues = append(res.Issues, Issue{0, s, "empty value"})
	}
	return res
}

type item struct {
	offset int
	text   string
}

// splitList splits on commas that are outside quoted strings. An unterminated
// quote runs to the end of the input; parseAltValue reports it.
func splitList(s string) []item {
	var out []item
	start := 0
	inQuote := false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case inQuote && c == '\\':
			i++
		case c == '"':
			inQuote = !inQuote
		case !inQuote && c == ',':
			out = append(out, item{start, s[start:i]})
			start = i + 1
		}
	}
	return append(out, item{start, s[start:]})
}

func parseAltValue(s string) (Entry, error) {
	e := Entry{MaxAge: DefaultMaxAge}
	p := &scanner{s: s}

	raw := p.token()
	if raw == "" {
		return e, fmt.Errorf("missing protocol-id")
	}
	alpn, err := percentDecode(raw)
	if err != nil {
		return e, err
	}
	e.ALPN = alpn
	if alpn != raw {
		e.RawALPN = raw
	}

	if !p.consume('=') {
		return e, fmt.Errorf("expected '=' after protocol-id")
	}
	if p.peek() != '"' {
		return e, fmt.Errorf("alt-authority is not a quoted string")
	}
	auth, err := p.quoted()
	if err != nil {
		return e, err
	}
	if e.Host, e.Port, err = parseAuthority(auth); err != nil {
		return e, err
	}

	for {
		p.ows()
		if p.done() {
			return e, nil
		}
		if !p.consume(';') {
			return e, fmt.Errorf("unexpected %q after alternative", p.rest())
		}
		p.ows()
		if p.done() {
			return e, errTrailingSemicolon
		}
		name := strings.ToLower(p.token())
		if name == "" {
			return e, fmt.Errorf("missing parameter name")
		}
		p.ows()
		if !p.consume('=') {
			return e, fmt.Errorf("parameter %q has no value", name)
		}
		p.ows()
		var val string
		if p.peek() == '"' {
			if val, err = p.quoted(); err != nil {
				return e, err
			}
		} else if val = p.token(); val == "" {
			return e, fmt.Errorf("parameter %q has an empty value", name)
		}
		switch name {
		case "ma":
			// delta-seconds (RFC 9111, 1.2.2): digits only; values too large
			// to represent are capped at 2^31, not rejected.
			if strings.Trim(val, "0123456789") != "" {
				return e, fmt.Errorf("invalid ma %q", val)
			}
			n, err := strconv.ParseUint(val, 10, 64)
			if err != nil || n > maxDelta {
				n = maxDelta
			}
			e.MaxAge = int(n)
		case "persist":
			// Only "1" has a defined meaning; other values are ignored (3.1).
			e.Persist = val == "1"
		default:
			if e.Params == nil {
				e.Params = map[string]string{}
			}
			e.Params[name] = val
		}
	}
}

func parseAuthority(a string) (string, int, error) {
	i := strings.LastIndexByte(a, ':')
	if i < 0 {
		return "", 0, fmt.Errorf("alt-authority %q has no port", a)
	}
	host, portStr := a[:i], a[i+1:]
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 || strings.ContainsAny(portStr, "+-") {
		return "", 0, fmt.Errorf("alt-authority %q has an invalid port", a)
	}
	if strings.HasPrefix(host, "[") {
		if !strings.HasSuffix(host, "]") || net.ParseIP(host[1:len(host)-1]) == nil {
			return "", 0, fmt.Errorf("alt-authority %q has an invalid IPv6 literal", a)
		}
	} else if strings.ContainsAny(host, ":[]/ \t") {
		return "", 0, fmt.Errorf("alt-authority %q has an invalid host", a)
	}
	return host, port, nil
}

func percentDecode(s string) (string, error) {
	if !strings.Contains(s, "%") {
		return s, nil
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			b.WriteByte(s[i])
			continue
		}
		if i+2 >= len(s) {
			return "", fmt.Errorf("bad percent-encoding in %q", s)
		}
		n, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
		if err != nil {
			return "", fmt.Errorf("bad percent-encoding in %q", s)
		}
		b.WriteByte(byte(n))
		i += 2
	}
	return b.String(), nil
}

// scanner walks one alt-value.
type scanner struct {
	s string
	i int
}

func (p *scanner) done() bool   { return p.i >= len(p.s) }
func (p *scanner) rest() string { return p.s[p.i:] }
func (p *scanner) peek() byte {
	if p.done() {
		return 0
	}
	return p.s[p.i]
}

func (p *scanner) consume(c byte) bool {
	if p.peek() == c {
		p.i++
		return true
	}
	return false
}

func (p *scanner) ows() {
	for !p.done() && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

// token reads an RFC 9110 token.
func (p *scanner) token() string {
	start := p.i
	for !p.done() && isTchar(p.s[p.i]) {
		p.i++
	}
	return p.s[start:p.i]
}

func (p *scanner) quoted() (string, error) {
	if !p.consume('"') {
		return "", fmt.Errorf("expected quoted string")
	}
	var b strings.Builder
	for !p.done() {
		c := p.s[p.i]
		p.i++
		switch c {
		case '"':
			return b.String(), nil
		case '\\':
			if p.done() {
				return "", fmt.Errorf("unterminated quoted string")
			}
			b.WriteByte(p.s[p.i])
			p.i++
		default:
			b.WriteByte(c)
		}
	}
	return "", fmt.Errorf("unterminated quoted string")
}

func isTchar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}
