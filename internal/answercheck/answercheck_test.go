package answercheck

import (
	"strings"
	"testing"
)

func ptr(s string) *string { return &s }

func TestSecretsManager_RequiresTheNameExactly_WithoutQuotingTheAnswer(t *testing.T) {
	if reason := SecretsManager("orders/db", ptr("orders/db")); reason != "" {
		t.Errorf("the same name: %s", reason)
	}
	for _, answered := range []*string{nil, ptr(""), ptr("orders/DB"), ptr("orders/other")} {
		reason := SecretsManager("orders/db", answered)
		if !strings.Contains(reason, "answered a request for secret 'orders/db'") {
			t.Errorf("%v: %q", answered, reason)
		}
		if answered != nil && *answered != "" && strings.Contains(reason, *answered) {
			t.Errorf("%v: the reason quotes the answer: %q", *answered, reason)
		}
	}
}

const testVaultURL = "https://v.vault.azure.net/"

func testVaultHost(t *testing.T) string {
	t.Helper()
	host, reason := KeyVaultHost(testVaultURL)
	if reason != "" {
		t.Fatal(reason)
	}
	return host
}

func TestKeyVault_RequiresTheSecretsIdOfTheName_FromTheVaultAskedOverHTTPS_IgnoringASCIICase(t *testing.T) {
	host := testVaultHost(t)
	for _, id := range []string{
		"https://v.vault.azure.net/secrets/db-password/0123456789abcdef",
		"https://v.vault.azure.net/secrets/DB-Password",
		"https://v.vault.azure.net/Secrets/db-password/",
		"https://V.Vault.Azure.NET/secrets/db-password",
		"https://v.vault.azure.net:443/secrets/db-password",
	} {
		if reason := KeyVault(host, "db-password", ptr(id)); reason != "" {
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
		// Another vault holding a secret of the same name, or the right vault without TLS.
		ptr("https://attacker-vault.vault.azure.net/secrets/db-password/abc"),
		ptr("https://v.vault.azure.net.evil.example/secrets/db-password"),
		ptr("https://v.vault.azure.net:8443/secrets/db-password"),
		ptr("http://v.vault.azure.net/secrets/db-password"),
	} {
		reason := KeyVault(host, "db-password", id)
		if !strings.Contains(reason, "answered a request for secret 'db-password'") {
			t.Errorf("%v: %q", deref(id), reason)
		}
		if id != nil && *id != "" && strings.Contains(reason, *id) || strings.Contains(reason, "attacker") || strings.Contains(reason, "other") && !strings.Contains(reason, "another") {
			t.Errorf("%v: the reason quotes the answer: %q", deref(id), reason)
		}
	}
	if reason := KeyVault(host, "db-key", ptr("https://v.vault.azure.net/secrets/db-\u212aey")); reason == "" {
		t.Error("the Kelvin sign matched k")
	}
}

func TestKeyVaultHost_RequiresHTTPS_AndNeverQuotesCredentials(t *testing.T) {
	for vaultURL, want := range map[string]string{
		"https://v.vault.azure.net/":     "v.vault.azure.net",
		"https://V.VAULT.azure.net":      "v.vault.azure.net",
		"https://v.vault.azure.net:443/": "v.vault.azure.net",
		"https://v.example:8443/":        "v.example:8443",
	} {
		if host, reason := KeyVaultHost(vaultURL); host != want || reason != "" {
			t.Errorf("%s: %q, %q", vaultURL, host, reason)
		}
	}
	for _, vaultURL := range []string{"", "v.vault.azure.net", "http://v.vault.azure.net/", "https:///path",
		"http://user:hunter2@v.vault.azure.net/?sig=token#frag", "https://user:hunter2@[::1/",
		// Anything beside the vault's address.
		"https://user:hunter2@v.vault.azure.net/", "https://hunter2@v.vault.azure.net", "https://@v.vault.azure.net/",
		"https://v.vault.azure.net/hunter2", "https://v.vault.azure.net/secrets/", "https://v.vault.azure.net//", "https://v.vault.azure.net/%2F",
		"https://v.vault.azure.net/?sig=token", "https://v.vault.azure.net?sig=token", "https://v.vault.azure.net/?",
		"https://v.vault.azure.net/#token", "https://v.vault.azure.net/#"} {
		host, reason := KeyVaultHost(vaultURL)
		if host != "" || reason == "" || strings.Contains(reason, "hunter2") || strings.Contains(reason, "token") {
			t.Errorf("%q: %q, %q", vaultURL, host, reason)
		}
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

func TestIsKeyVaultSecretNotFound_TakesOnlyKeyVaultsOwn404(t *testing.T) {
	if !IsKeyVaultSecretNotFound(404, "SecretNotFound") {
		t.Error("Key Vault's own 404 wasn't recognised")
	}
	if IsKeyVaultSecretNotFound(404, "ResponseWithheld") || IsKeyVaultSecretNotFound(404, "") || IsKeyVaultSecretNotFound(403, "SecretNotFound") {
		t.Error("another answer was taken for a missing secret")
	}
}
