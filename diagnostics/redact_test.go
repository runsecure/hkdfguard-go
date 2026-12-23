package diagnostics

import (
	"errors"
	"strings"
	"testing"
)

func withSensitive(t *testing.T, c *Component, enabled bool) {
	t.Helper()
	original := c.SensitiveLoggingEnabled()
	c.SetSensitiveLogging(enabled)
	t.Cleanup(func() { c.SetSensitiveLogging(original) })
}

func TestLoggedError_WithSensitiveLoggingOn_IsTheErrorItself(t *testing.T) {
	withSensitive(t, Cache, true)
	err := errors.New("couldn't read 'myapp/db'")
	if got := Cache.LoggedError(err, "myapp/db"); got != err {
		t.Errorf("got %v", got)
	}
}

func TestLoggedError_WithSensitiveLoggingOff_RemovesEveryNameInEverySpelling(t *testing.T) {
	withSensitive(t, Cache, false)
	for _, tc := range []struct {
		names         []string
		message, want string
	}{
		{[]string{"myapp/db"}, "couldn't read 'myapp/db' from Vault: GET https://v/v1/secret/data/myapp/db: 503",
			"couldn't read '[redacted]' from Vault: GET https://v/v1/secret/data/[redacted]: 503"},
		{[]string{"Db-Password"}, "GET https://kv.vault.azure.net/secrets/db-password/ 403", "GET https://kv.vault.azure.net/secrets/[redacted]/ 403"},
		{[]string{"a b"}, "path a%20b and query a+b and raw 'a b'", "path [redacted] and query [redacted] and raw '[redacted]'"},
		{[]string{"db"}, "db-password and mydb and db_x stay; 'db' and /db/ go", "db-password and mydb and db_x stay; '[redacted]' and /[redacted]/ go"},
		{[]string{"x", "y"}, "x then y", "[redacted] then [redacted]"},
		// A service may attach something of its own to the name: Secrets Manager's ARN suffix.
		{[]string{"prod/db"}, "arn:aws:secretsmanager:eu-west-1:111122223333:secret:prod/db-AbCdEf not found",
			"arn:aws:secretsmanager:eu-west-1:111122223333:secret:[redacted]-AbCdEf not found"},
		{[]string{"api_key"}, "versions/api_key_v2 and myapi_key1", "versions/[redacted]_v2 and my[redacted]1"},
		// Whatever the order given, a name inside a longer one never leaves the rest behind.
		{[]string{"prod", "prod/db", "prod/db#key"}, "no 'prod/db#key' in prod/db", "no '[redacted]' in [redacted]"},
		{[]string{""}, "nothing to do", "nothing to do"},
	} {
		got := Cache.LoggedError(errors.New(tc.message), tc.names...)
		if got.Error() != tc.want {
			t.Errorf("%v in %q:\n got %q\nwant %q", tc.names, tc.message, got.Error(), tc.want)
		}
	}
}

// A wrapped SDK's or service's JSON error may quote a name escaped, and Go's %q may too.
func TestLoggedError_RemovesJSONEscapedAndGoQuotedSpellings(t *testing.T) {
	withSensitive(t, Cache, false)
	for name, messages := range map[string][]string{
		"prod/orders": {`{"error":"no secret \"prod\/orders\""}`, `{"error":"prod/orders not found"}`},
		"my secret":   {`{"message":"my\u0020secret is gone"}`, `{"message":"my\u0020secret"}`},
		"a<b&c":       {`{"m":"a\u003cb\u0026c"}`, `{"m":"a<b&c"}`},
		"café/tab\t":  {`failed: "caf\u00e9\/tab\t"`, `{"m":"caf\u00e9/tab\t"}`},
		"line\nbreak": {`lookup "line\nbreak": refused`, `{"m":"line\nbreak"}`, `{"m":"line\u000abreak"}`},
		"émoji😀":      {`lookup "\u00e9moji\U0001f600" failed`, `{"m":"\u00e9moji\ud83d\ude00"}`, `lookup "émoji😀" failed`},
	} {
		for _, message := range messages {
			got := Cache.LoggedError(errors.New(message), name).Error()
			if !strings.Contains(got, RedactedName) {
				t.Errorf("%q in %s: %s", name, message, got)
			}
		}
	}
}

func TestLoggedError_DoesNotWrapTheOriginal(t *testing.T) {
	withSensitive(t, Cache, false)
	got := Cache.LoggedError(errors.New("secret 'name' failed"), "name")
	if errors.Unwrap(got) != nil || strings.Contains(got.Error(), "'name'") {
		t.Errorf("got %q wrapping %v", got, errors.Unwrap(got))
	}
	if Cache.LoggedError(nil, "name") != nil {
		t.Error("nil error became non-nil")
	}
}

type prefixingSource struct{ prefix string }

func (s prefixingSource) LoggedNames(name string) []string {
	return []string{name, s.prefix + name}
}

func TestLoggedNames_AreTheNameAndWhateverEachSourceDerivesFromIt_Once(t *testing.T) {
	sources := []any{prefixingSource{"app/"}, struct{}{}, prefixingSource{"team/"}, prefixingSource{"app/"}}

	got := LoggedNames("db", sources...)

	want := []string{"db", "app/db", "team/db"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := LoggedNames[any]("db"); len(got) != 1 || got[0] != "db" {
		t.Errorf("no sources: %q", got)
	}
}
