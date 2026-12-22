package answercheck

import (
	"strings"
	"testing"
)

func ptr(s string) *string { return &s }

func TestSecretsManager_RequiresTheNameExactly(t *testing.T) {
	if reason := SecretsManager("orders/db", ptr("orders/db")); reason != "" {
		t.Errorf("the same name: %s", reason)
	}
	for _, answered := range []*string{nil, ptr(""), ptr("orders/DB"), ptr("orders/other")} {
		if reason := SecretsManager("orders/db", answered); !strings.Contains(reason, "answered a request for secret 'orders/db'") {
			t.Errorf("%v: %q", answered, reason)
		}
	}
}

func TestKeyVault_RequiresTheSecretsIdOfTheName_IgnoringASCIICase(t *testing.T) {
	for _, id := range []string{
		"https://v.vault.azure.net/secrets/db-password/0123456789abcdef",
		"https://v.vault.azure.net/secrets/DB-Password",
		"https://v.vault.azure.net/Secrets/db-password/",
	} {
		if reason := KeyVault("db-password", ptr(id)); reason != "" {
			t.Errorf("%s: %s", id, reason)
		}
	}
	for _, id := range []*string{
		nil,
		ptr(""),
		ptr("not a url"),
		ptr("/secrets/db-password"),
		ptr("https://v.vault.azure.net/keys/db-password/1"),
		ptr("https://v.vault.azure.net/certificates/db-password"),
		ptr("https://v.vault.azure.net/secrets/other/1"),
		ptr("https://v.vault.azure.net/secrets/db-password/1/extra"),
		ptr("https://v.vault.azure.net/secrets//1"),
	} {
		if reason := KeyVault("db-password", id); !strings.Contains(reason, "answered a request for secret 'db-password'") {
			t.Errorf("%v: %q", id, reason)
		}
	}
	if reason := KeyVault("db-key", ptr("https://v.vault.azure.net/secrets/db-\u212aey")); reason == "" {
		t.Error("the Kelvin sign matched k")
	}
}

func TestTopLevelString_ReadsOneStringProperty(t *testing.T) {
	for body, want := range map[string]*string{
		`{"Name":"orders/db","SecretString":"x"}`: ptr("orders/db"),
		`{"Name":"orders\/d\u0062"}`:              ptr("orders/db"),
		`{"x":{"Name":"nested"}}`:                 nil,
		`{"Name":5}`:                              nil,
		`{"Name":"a","Name":"b"}`:                 nil,
		`{"name":"lower"}`:                        nil,
		`["Name"]`:                                nil,
		`{"Name":"unterminated`:                   nil,
	} {
		got := TopLevelString([]byte(body), "Name")
		if (got == nil) != (want == nil) || got != nil && *got != *want {
			t.Errorf("%s: got %v", body, deref(got))
		}
	}
}
