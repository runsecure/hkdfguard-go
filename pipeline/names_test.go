package pipeline_test

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/pipeline"
	"github.com/runsecure/hkdfguard-go/pipeline/internal/pipelinetest"
)

// The conformance tests of the pipeline names and template escapes spec, version 1, §7.

// namesStore holds any name of ASCII letters, digits, '-', '_', '.' and '/', so only the writer's own
// rules refuse one; every secret's value is "value of <name>".
type namesStore struct{}

func (namesStore) IsValidName(name string) bool {
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("-_./", c) >= 0) {
			return false
		}
	}
	return true
}

func (namesStore) ReadSecret(ctx context.Context, name string, secret *pipeline.Secret) error {
	keys := map[string]string{}
	for _, request := range secret.Requests() {
		if request.Key == "" {
			if err := secret.ProtectSecret(ctx, []byte("value of "+request.SecretName)); err != nil {
				return err
			}
		} else {
			keys[request.Key] = "value of " + request.SecretName
		}
	}
	if len(keys) == 0 {
		return nil
	}
	object, err := json.Marshal(keys)
	if err != nil {
		return err
	}
	return secret.ProtectKeys(ctx, object)
}

func namesWriter(protector hkdfguard.PipelineDataProtector, names ...string) (*pipeline.Writer, error) {
	return pipeline.New(protector, names, namesStore{}, pipeline.Options{})
}

func TestEveryAmbiguousName_IsRefused_NamingTheSecretAndTheRule(t *testing.T) {
	protector := pipelinetest.NewProtector(t)
	for rule, names := range map[string][]string{
		"N1": {"a__b", "a/b__c", "a#b__c"},
		"N2": {"a_/b", "a/_b", "a_#b", "a#_b"},
		"N3": {"/a", "a/", "a//b", "a/#b"},
		"N4": {"a#b/c", "a#b#c"},
	} {
		for _, name := range names {
			_, err := namesWriter(protector, "ok", name)
			if !errors.Is(err, pipeline.ErrInvalidArgument) || !strings.Contains(err.Error(), "'"+name+"'") {
				t.Errorf("%s: %q: error = %v", rule, name, err)
			}
			if err != nil && !strings.Contains(err.Error(), rule) {
				t.Errorf("%s: %q: the error doesn't name the rule: %v", rule, name, err)
			}
		}
	}
}

func TestAnUnderscoreNotBesideASeparator_IsAccepted_WithItsFileName(t *testing.T) {
	protector := pipelinetest.NewProtector(t)
	for name, fileName := range map[string]string{
		"a_b":               "a_b",
		"_a/b":              "_a__b",
		"a/b_":              "a__b_",
		"a_b/c_d#e_f":       "a_b__c_d__e_f",
		"prod/app#password": "prod__app__password",
	} {
		w, err := namesWriter(protector, name)
		if err != nil {
			t.Errorf("%q: %v", name, err)
			continue
		}
		if err := w.PullSecrets(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := slices.Collect(func(yield func(string) bool) {
			for k := range w.ProtectedSecrets() {
				yield(k)
			}
		}); !slices.Equal(got, []string{fileName}) || pipeline.FileName(name) != fileName {
			t.Errorf("%q: file names %q, want %q", name, got, fileName)
		}
	}
}

func TestNamesSharingAFileName_AreRefused(t *testing.T) {
	protector := pipelinetest.NewProtector(t)
	for _, names := range [][]string{{"a/b", "a#b"}, {"item", "ITEM"}, {"a/b", "A#B"}} {
		if _, err := namesWriter(protector, names...); !errors.Is(err, pipeline.ErrInvalidArgument) {
			t.Errorf("%q: error = %v", names, err)
		}
	}
}

func pulledNamesWriter(t *testing.T, protector hkdfguard.PipelineDataProtector, names ...string) *pipeline.Writer {
	t.Helper()
	w, err := namesWriter(protector, names...)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.PullSecrets(t.Context()); err != nil {
		t.Fatal(err)
	}
	return w
}

func TestWithoutReplace_AFolderHoldingOneOfTheFiles_InAnyCase_GetsNothing(t *testing.T) {
	protector := pipelinetest.NewProtector(t)
	folder := t.TempDir()
	existing := filepath.Join(folder, "ITEM")
	if err := os.WriteFile(existing, []byte("theirs"), 0o600); err != nil {
		t.Fatal(err)
	}

	err := pulledNamesWriter(t, protector, "another", "item").WriteProtectedSecretFiles(folder, hkdfguard.ReplaceExisting(false))

	if !errors.Is(err, fs.ErrExist) || !strings.Contains(err.Error(), "ITEM") {
		t.Fatalf("error = %v, want fs.ErrExist naming ITEM", err)
	}
	if got := pipelinetest.FileNames(t, folder); !slices.Equal(got, []string{"ITEM"}) {
		t.Errorf("the folder holds %q", got)
	}
	if contents, _ := os.ReadFile(existing); string(contents) != "theirs" {
		t.Errorf("ITEM holds %q", contents)
	}
}

func TestWithoutReplace_ASecondRunsSameFileName_IsRefused_AndTheFirstValueKept(t *testing.T) {
	protector := pipelinetest.NewProtector(t)
	folder := t.TempDir()
	if err := pulledNamesWriter(t, protector, "a/b").WriteProtectedSecretFiles(folder, hkdfguard.ReplaceExisting(false)); err != nil {
		t.Fatal(err)
	}

	err := pulledNamesWriter(t, protector, "a#b").WriteProtectedSecretFiles(folder, hkdfguard.ReplaceExisting(false))

	if !errors.Is(err, fs.ErrExist) {
		t.Fatalf("error = %v, want fs.ErrExist", err)
	}
	contents, err := os.ReadFile(filepath.Join(folder, "a__b"))
	if err != nil {
		t.Fatal(err)
	}
	if got := pipelinetest.Decrypt(t, protector, string(contents), "a__b"); got != "value of a/b" {
		t.Errorf("a__b holds %q", got)
	}
}

func TestWithoutReplace_AnEmptyFolder_GetsEveryFile_AndNoTemporaryFile(t *testing.T) {
	protector := pipelinetest.NewProtector(t)
	folder := filepath.Join(t.TempDir(), "new")

	if err := pulledNamesWriter(t, protector, "a", "b/c", "d#e").WriteProtectedSecretFiles(folder, hkdfguard.ReplaceExisting(false)); err != nil {
		t.Fatal(err)
	}

	if got := pipelinetest.FileNames(t, folder); !slices.Equal(got, []string{"a", "b__c", "d__e"}) {
		t.Errorf("the folder holds %q", got)
	}
}

func TestByDefault_WritingTwice_ReplacesEachFile(t *testing.T) {
	protector := pipelinetest.NewProtector(t)
	folder := t.TempDir()
	if err := pulledNamesWriter(t, protector, "a/b").WriteProtectedSecretFiles(folder); err != nil {
		t.Fatal(err)
	}

	if err := pulledNamesWriter(t, protector, "a#b").WriteProtectedSecretFiles(folder, hkdfguard.ReplaceExisting(true)); err != nil {
		t.Fatal(err)
	}

	contents, _ := os.ReadFile(filepath.Join(folder, "a__b"))
	if got := pipelinetest.Decrypt(t, protector, string(contents), "a__b"); got != "value of a#b" {
		t.Errorf("a__b holds %q", got)
	}
}

// A name can hold a line break or a terminal's control characters, which must not reach a log as they are.
func TestAnUnprintableName_IsEscapedInErrors(t *testing.T) {
	const name = "a\nlevel=ERROR \x1b[2J"
	_, refused := namesWriter(pipelinetest.NewProtector(t), name)
	if !errors.Is(refused, pipeline.ErrInvalidArgument) {
		t.Fatalf("got %v; want ErrInvalidArgument", refused)
	}
	for _, err := range []error{refused, &pipeline.MissingSecretsError{SecretNames: []string{"db", name}}} {
		if strings.ContainsAny(err.Error(), "\n\x1b") || !strings.Contains(err.Error(), `a\nlevel=ERROR`) {
			t.Errorf("not escaped: %q", err.Error())
		}
	}
}
