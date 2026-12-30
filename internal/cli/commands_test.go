package cli

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tresor/internal/tresor"
)

func withWorkingDir(t *testing.T, dir string, fn func()) {
	t.Helper()
	old, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	defer func() {
		if err := os.Chdir(old); err != nil {
			t.Fatalf("restore cwd: %v", err)
		}
	}()
	fn()
}

func writePasswordFile(t *testing.T, password string) string {
	t.Helper()
	path := "pw.txt"
	if err := os.WriteFile(path, []byte(password+"\n"), 0o600); err != nil {
		t.Fatalf("write password file: %v", err)
	}
	return path
}

func TestEnsureTreeExtension(t *testing.T) {
	if got := ensureTreeExtension("vault"); got != "vault.tre" {
		t.Fatalf("got %q", got)
	}
	if got := ensureTreeExtension("vault.tre"); got != "vault.tre" {
		t.Fatalf("got %q", got)
	}
	if got := ensureTreeExtension("vault.bak"); got != "vault.bak" {
		t.Fatalf("got %q", got)
	}
}

func TestConflictHandlerFromFlag(t *testing.T) {
	handler, err := conflictHandlerFromFlag("ignore")
	if err != nil {
		t.Fatalf("ignore: %v", err)
	}
	action, err := handler("note.txt")
	if err != nil || action != tresor.ConflictIgnore {
		t.Fatalf("ignore handler returned %v %v", action, err)
	}

	handler, err = conflictHandlerFromFlag("overwrite")
	if err != nil {
		t.Fatalf("overwrite: %v", err)
	}
	action, err = handler("note.txt")
	if err != nil || action != tresor.ConflictOverwrite {
		t.Fatalf("overwrite handler returned %v %v", action, err)
	}

	handler, err = conflictHandlerFromFlag("rename")
	if err != nil {
		t.Fatalf("rename: %v", err)
	}
	action, err = handler("note.txt")
	if err != nil || action != tresor.ConflictRename {
		t.Fatalf("rename handler returned %v %v", action, err)
	}

	handler, err = conflictHandlerFromFlag("prompt")
	if err != nil || handler != nil {
		t.Fatalf("prompt should leave handler unset, got %v %v", handler, err)
	}

	_, err = conflictHandlerFromFlag("explode")
	if err == nil || !strings.Contains(err.Error(), "invalid --on-conflict") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestCLIEncryptDecryptListExtract(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		if err := os.MkdirAll(filepath.Join("src", "nested"), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(filepath.Join("src", "nested", "note.txt"), []byte("cli-secret"), 0o644); err != nil {
			t.Fatalf("write file: %v", err)
		}
		pw := writePasswordFile(t, "cli-password")

		encryptCmd := newEncryptCmd()
		encryptCmd.SetArgs([]string{"--password-file", pw, "--file", "vault", "src"})
		if err := encryptCmd.Execute(); err != nil {
			t.Fatalf("encrypt: %v", err)
		}
		if _, err := os.Stat("vault.tre"); err != nil {
			t.Fatalf("expected vault.tre: %v", err)
		}

		listCmd := newListCmd()
		listCmd.SetArgs([]string{"--password-file", pw, "--file", "vault.tre"})
		if err := listCmd.Execute(); err != nil {
			t.Fatalf("list: %v", err)
		}

		if err := os.RemoveAll("src"); err != nil {
			t.Fatalf("remove src: %v", err)
		}

		extractCmd := newExtractCmd()
		extractCmd.SetArgs([]string{"--password-file", pw, "--file", "vault.tre", "--on-conflict", "ignore", "src/nested/note.txt"})
		if err := extractCmd.Execute(); err != nil {
			t.Fatalf("extract: %v", err)
		}
		got, err := os.ReadFile("note.txt")
		if err != nil {
			t.Fatalf("read extracted file: %v", err)
		}
		if string(got) != "cli-secret" {
			t.Fatalf("extracted content %q", got)
		}

		if err := os.Remove("note.txt"); err != nil {
			t.Fatalf("remove extracted file: %v", err)
		}

		decryptCmd := newDecryptCmd()
		decryptCmd.SetArgs([]string{"--password-file", pw, "--file", "vault.tre", "--on-conflict", "overwrite"})
		if err := decryptCmd.Execute(); err != nil {
			t.Fatalf("decrypt: %v", err)
		}
		got, err = os.ReadFile(filepath.Join("src", "nested", "note.txt"))
		if err != nil {
			t.Fatalf("read decrypted file: %v", err)
		}
		if string(got) != "cli-secret" {
			t.Fatalf("decrypted content %q", got)
		}
	})
}

func TestCLIRejectsMissingContainerAndBadConflictFlag(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		pw := writePasswordFile(t, "cli-password")

		decryptCmd := newDecryptCmd()
		decryptCmd.SetArgs([]string{"--password-file", pw, "--file", "missing.tre"})
		if err := decryptCmd.Execute(); err == nil {
			t.Fatal("expected decrypt to fail for a missing container")
		}

		if err := os.WriteFile("vault.tre", []byte("not-a-container"), 0o644); err != nil {
			t.Fatalf("write dummy container: %v", err)
		}
		decryptCmd = newDecryptCmd()
		decryptCmd.SetArgs([]string{"--password-file", pw, "--file", "vault.tre", "--on-conflict", "explode"})
		err := decryptCmd.Execute()
		if err == nil || !strings.Contains(err.Error(), "invalid --on-conflict") {
			t.Fatalf("unexpected conflict flag error: %v", err)
		}
	})
}

func TestCLIPasswordDoesNotAppearInListOutput(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		if err := os.WriteFile("note.txt", []byte("visible"), 0o644); err != nil {
			t.Fatalf("write file: %v", err)
		}
		password := "super-secret-password-value"
		pw := writePasswordFile(t, password)

		encryptCmd := newEncryptCmd()
		encryptCmd.SetArgs([]string{"--password-file", pw, "--file", "vault.tre", "note.txt"})
		if err := encryptCmd.Execute(); err != nil {
			t.Fatalf("encrypt: %v", err)
		}

		oldStdout := os.Stdout
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatalf("pipe: %v", err)
		}
		os.Stdout = w
		listCmd := newListCmd()
		listCmd.SetArgs([]string{"--password-file", pw, "--file", "vault.tre"})
		listErr := listCmd.Execute()
		_ = w.Close()
		os.Stdout = oldStdout
		out, _ := io.ReadAll(r)
		_ = r.Close()
		if listErr != nil {
			t.Fatalf("list: %v", listErr)
		}
		if strings.Contains(string(out), password) {
			t.Fatal("list output leaked the password")
		}
		if !strings.Contains(string(out), "note.txt") {
			t.Fatalf("list output missing file name: %q", out)
		}
	})
}

func TestFormatListWindowsIncludesCounts(t *testing.T) {
	oldStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	formatListWindows([]tresor.ListedEntry{
		{Path: "src", IsDir: true, ModTime: 1},
		{Path: "src/note.txt", Size: 4, ModTime: 1},
	})
	_ = w.Close()
	os.Stdout = oldStdout
	out, _ := io.ReadAll(r)
	_ = r.Close()

	text := string(out)
	if !strings.Contains(text, "src/note.txt") {
		t.Fatalf("missing file in list output: %q", text)
	}
	if !strings.Contains(text, "1 File(s)") {
		t.Fatalf("missing file count: %q", text)
	}
}
