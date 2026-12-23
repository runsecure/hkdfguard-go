// Package testsettings reads the local settings file the integration tests of the secret caches
// name their cloud resources in.
//
// Test support only: it is internal to this repository, and nothing outside a _test.go file imports
// it.
package testsettings

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Settings is the settings file name at the repository root - two directories above the package
// under test, where go test runs - as NAME=value lines, '#' and '!' starting a comment; empty if
// there is none. A local file, ignored by git, naming resources only: no credential ever goes in it.
func Settings(t testing.TB, name string) map[string]string {
	t.Helper()
	values := map[string]string{}
	file, err := os.Open(filepath.Join("..", "..", name))
	if errors.Is(err, os.ErrNotExist) {
		return values
	}
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		name, value, found := strings.Cut(line, "=")
		if line != "" && !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "!") && found && strings.TrimSpace(name) != "" {
			values[strings.TrimSpace(name)] = strings.TrimSpace(value)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return values
}
