package printable

import (
	"errors"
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

type serverError struct{ message string }

func (e *serverError) Error() string { return e.message }

func TestError_EscapesAndCutsTheMessage_AndStillWraps(t *testing.T) {
	if Error(nil) != nil {
		t.Error("nil isn't nil")
	}
	if clean := (&serverError{"denied"}); Error(clean) != error(clean) {
		t.Error("an error that needs nothing was wrapped")
	}
	for _, message := range []string{"denied\nlevel=ERROR forged \x1b[2J", strings.Repeat("x", 1<<20)} {
		cause := &serverError{message}
		err := Error(cause)
		if text := err.Error(); strings.ContainsAny(text, "\n\x1b") || len(text) > maxErrorText+3 {
			t.Errorf("got %.100q, %d bytes", text, len(text))
		}
		if found := (*serverError)(nil); !errors.As(err, &found) || found != cause {
			t.Errorf("%.20q: doesn't wrap its cause", message)
		}
	}
}

func TestErrorf_WrapsTheSentinel_AndEscapesTheReason(t *testing.T) {
	sentinel := errors.New("invalid")
	err := Errorf(sentinel, "'%s' isn't valid", "a\nb")
	if !errors.Is(err, sentinel) || err.Error() != `invalid: 'a\nb' isn't valid` {
		t.Errorf("got %q", err)
	}
}
