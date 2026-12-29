package printable

import (
	"strings"
	"testing"
)

func TestText_EscapesOnlyWhatIsntPrintable(t *testing.T) {
	for in, want := range map[string]string{
		"":                              "",
		`CN=Müller "A", O='Contoso\'`:   `CN=Müller "A", O='Contoso\'`,
		"a\nlevel=INFO msg=fine\r\tb":   `a\nlevel=INFO msg=fine\r\tb`,
		"\x1b[2J":                       `\x1b[2J`,
		"a\u2028b\u202ec\u0085d\u200be": `a\u2028b\u202ec\u0085d\u200be`,
		"bad\xffbyte":                   `bad\xffbyte`,
		"a real \ufffd, and \n":         "a real \ufffd, and " + `\n`,
	} {
		if got := Text(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestLimited_CutsLongText(t *testing.T) {
	if got := Limited("é\n", 3); got != `é\n` {
		t.Errorf("text at the limit: %q", got)
	}
	for _, in := range []string{strings.Repeat("é", 11), strings.Repeat("\n", 6), strings.Repeat("x", 1<<20)} {
		if got := Limited(in, 10); !strings.HasSuffix(got, "...") || len([]rune(got)) != 13 {
			t.Errorf("%.20q: got %q", in, got)
		}
	}
}
