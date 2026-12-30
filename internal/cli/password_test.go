package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testPasswordIO(stdin string, interactive bool, env string) (passwordIO, *bytes.Buffer) {
	stderr := &bytes.Buffer{}
	return passwordIO{
		stdin:       strings.NewReader(stdin),
		stderr:      stderr,
		interactive: interactive,
		getenv: func(key string) string {
			if key == passwordEnvVar {
				return env
			}
			return ""
		},
		readSecret: func(label string) (string, error) {
			return "", os.ErrInvalid
		},
	}, stderr
}

func TestResolvePasswordFromStdin(t *testing.T) {
	pio, _ := testPasswordIO("secret-from-stdin\n", false, "")
	got, err := resolvePassword(passwordFlags{stdin: true}, false, pio)
	if err != nil {
		t.Fatalf("resolvePassword: %v", err)
	}
	if got != "secret-from-stdin" {
		t.Fatalf("got %q", got)
	}
}

func TestResolvePasswordFromFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(path, []byte("secret-from-file\nignored\n"), 0o600); err != nil {
		t.Fatalf("write password file: %v", err)
	}

	pio, _ := testPasswordIO("", false, "")
	got, err := resolvePassword(passwordFlags{file: path}, false, pio)
	if err != nil {
		t.Fatalf("resolvePassword: %v", err)
	}
	if got != "secret-from-file" {
		t.Fatalf("got %q", got)
	}
}

func TestResolvePasswordFromEnv(t *testing.T) {
	pio, _ := testPasswordIO("", false, "secret-from-env")
	got, err := resolvePassword(passwordFlags{}, false, pio)
	if err != nil {
		t.Fatalf("resolvePassword: %v", err)
	}
	if got != "secret-from-env" {
		t.Fatalf("got %q", got)
	}
}

func TestResolvePasswordFlagWarns(t *testing.T) {
	pio, stderr := testPasswordIO("", false, "")
	got, err := resolvePassword(passwordFlags{password: "flag-secret"}, false, pio)
	if err != nil {
		t.Fatalf("resolvePassword: %v", err)
	}
	if got != "flag-secret" {
		t.Fatalf("got %q", got)
	}
	if !strings.Contains(stderr.String(), "--password-stdin") {
		t.Fatalf("expected deprecation warning, got %q", stderr.String())
	}
}

func TestResolvePasswordRejectsMissingSource(t *testing.T) {
	pio, _ := testPasswordIO("", false, "")
	_, err := resolvePassword(passwordFlags{}, false, pio)
	if err == nil {
		t.Fatal("expected error when no password source is available")
	}
}

func TestResolvePasswordRejectsMultipleSources(t *testing.T) {
	pio, _ := testPasswordIO("secret\n", false, "")
	_, err := resolvePassword(passwordFlags{password: "flag-secret", stdin: true}, false, pio)
	if err == nil {
		t.Fatal("expected error for multiple password sources")
	}
}

func TestResolvePasswordRejectsEmptyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(path, []byte("\n"), 0o600); err != nil {
		t.Fatalf("write password file: %v", err)
	}

	pio, _ := testPasswordIO("", false, "")
	_, err := resolvePassword(passwordFlags{file: path}, false, pio)
	if err == nil {
		t.Fatal("expected empty password file to be rejected")
	}
}

func TestResolvePasswordRejectsMissingFile(t *testing.T) {
	pio, _ := testPasswordIO("", false, "")
	_, err := resolvePassword(passwordFlags{file: filepath.Join(t.TempDir(), "missing.txt")}, false, pio)
	if err == nil {
		t.Fatal("expected missing password file to be rejected")
	}
}

func TestResolveEncryptPasswordMismatch(t *testing.T) {
	pio, _ := testPasswordIO("", true, "")
	calls := 0
	pio.readSecret = func(label string) (string, error) {
		calls++
		if calls == 1 {
			return "first-secret", nil
		}
		return "second-secret", nil
	}

	_, err := resolvePassword(passwordFlags{}, true, pio)
	if err == nil {
		t.Fatal("expected mismatched encrypt passwords to fail")
	}
	if !strings.Contains(err.Error(), "passwords do not match") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestResolvePasswordStdinInteractiveUsesPrompt(t *testing.T) {
	pio, _ := testPasswordIO("ignored-stdin\n", true, "")
	pio.readSecret = func(label string) (string, error) {
		return "prompt-secret", nil
	}

	got, err := resolvePassword(passwordFlags{stdin: true}, false, pio)
	if err != nil {
		t.Fatalf("resolvePassword: %v", err)
	}
	if got != "prompt-secret" {
		t.Fatalf("got %q", got)
	}
}

func TestResolveEncryptPasswordConfirm(t *testing.T) {
	pio, _ := testPasswordIO("", true, "")
	calls := 0
	pio.readSecret = func(label string) (string, error) {
		calls++
		return "same-secret", nil
	}

	got, err := resolvePassword(passwordFlags{}, true, pio)
	if err != nil {
		t.Fatalf("resolvePassword: %v", err)
	}
	if got != "same-secret" {
		t.Fatalf("got %q", got)
	}
	if calls != 2 {
		t.Fatalf("confirm prompts = %d, want 2", calls)
	}
}
