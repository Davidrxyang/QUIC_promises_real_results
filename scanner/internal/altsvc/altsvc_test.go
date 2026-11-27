package altsvc

import (
	"reflect"
	"testing"
)

func TestParseValid(t *testing.T) {
	tests := []struct {
		in   string
		want []Entry
	}{
		{`h3=":443"`, []Entry{{ALPN: "h3", Port: 443, MaxAge: DefaultMaxAge}}},
		{`h3=":443"; ma=86400, h3-29=":443"; ma=86400`, []Entry{
			{ALPN: "h3", Port: 443, MaxAge: 86400},
			{ALPN: "h3-29", Port: 443, MaxAge: 86400},
		}},
		{`h3="alt.example.com:8443";ma=60;persist=1`, []Entry{
			{ALPN: "h3", Host: "alt.example.com", Port: 8443, MaxAge: 60, Persist: true},
		}},
		{`h3="[2001:db8::1]:443"`, []Entry{{ALPN: "h3", Host: "[2001:db8::1]", Port: 443, MaxAge: DefaultMaxAge}}},
		{`w%3Dx%3Ay=":443"`, []Entry{{ALPN: "w=x:y", RawALPN: "w%3Dx%3Ay", Port: 443, MaxAge: DefaultMaxAge}}},
		{`h3=":443"; MA=10; foo="a,b"`, []Entry{
			{ALPN: "h3", Port: 443, MaxAge: 10, Params: map[string]string{"foo": "a,b"}},
		}},
		{`h3=":443",, h2=":443"`, []Entry{
			{ALPN: "h3", Port: 443, MaxAge: DefaultMaxAge},
			{ALPN: "h2", Port: 443, MaxAge: DefaultMaxAge},
		}},
		{`h3="\:443"`, []Entry{{ALPN: "h3", Port: 443, MaxAge: DefaultMaxAge}}},
		{`h3=":443"; ma=4294967295`, []Entry{{ALPN: "h3", Port: 443, MaxAge: maxDelta}}},
		{`h3=":443"; ma=99999999999999999999999`, []Entry{{ALPN: "h3", Port: 443, MaxAge: maxDelta}}},
	}
	for _, tt := range tests {
		r := ParseString(tt.in)
		if r.Malformed() {
			t.Errorf("%q: unexpected issues %+v", tt.in, r.Issues)
		}
		if !reflect.DeepEqual(r.Entries, tt.want) {
			t.Errorf("%q:\n got  %+v\n want %+v", tt.in, r.Entries, tt.want)
		}
	}
}

func TestParseMultipleLines(t *testing.T) {
	r := Parse([]string{`h3=":443"`, `h2=":443"`})
	if r.Malformed() || len(r.Entries) != 2 {
		t.Fatalf("got %+v", r)
	}
}

func TestParseClear(t *testing.T) {
	r := ParseString(" clear ")
	if !r.Clear || r.Malformed() || len(r.Entries) != 0 {
		t.Fatalf("got %+v", r)
	}
	r = ParseString(`clear, h3=":443"`)
	if r.Clear || !r.Malformed() || len(r.Entries) != 1 {
		t.Fatalf("clear mixed with entries: got %+v", r)
	}
}

func TestParseMalformed(t *testing.T) {
	tests := []string{
		``,
		`h3=:443`,               // unquoted authority
		`h3=":443`,              // unterminated quote
		`h3="443"`,              // no colon
		`h3=":0"`,               // port out of range
		`h3=":70000"`,           // port out of range
		`h3=":abc"`,             // non-numeric port
		`h3=":+443"`,            // sign in port
		`h3`,                    // no authority
		`=":443"`,               // no protocol-id
		`h3=":443"; ma=abc`,     // bad ma
		`h3=":443"; ma=-1`,      // bad ma
		`h3=":443"; ma`,         // parameter without value
		`h3=":443" junk`,        // trailing garbage
		`h3="[2001:db8::1:443"`, // broken IPv6 literal
		`h3="a b:443"`,          // space in host
		`h%zz=":443"`,           // bad percent-encoding
	}
	for _, in := range tests {
		r := ParseString(in)
		if !r.Malformed() {
			t.Errorf("%q: expected an issue, got %+v", in, r)
		}
		if len(r.Entries) != 0 {
			t.Errorf("%q: expected no entries, got %+v", in, r.Entries)
		}
	}
}

func TestParseKeepsGoodEntries(t *testing.T) {
	r := ParseString(`h3=:443, h3-29=":443"; ma=10, h2=":443"; ma=x`)
	if len(r.Issues) != 2 {
		t.Errorf("issues: got %+v", r.Issues)
	}
	if len(r.Entries) != 1 || r.Entries[0].ALPN != "h3-29" {
		t.Errorf("entries: got %+v", r.Entries)
	}
}

func TestParseTrailingSemicolon(t *testing.T) {
	r := ParseString(`h3=":443";ma=2592000;, h2=":443"; ma=60`)
	if !r.Malformed() || len(r.Issues) != 1 {
		t.Errorf("want one issue, got %+v", r.Issues)
	}
	want := []Entry{{ALPN: "h3", Port: 443, MaxAge: 2592000}, {ALPN: "h2", Port: 443, MaxAge: 60}}
	if !reflect.DeepEqual(r.Entries, want) {
		t.Errorf("entries: got %+v", r.Entries)
	}
}
