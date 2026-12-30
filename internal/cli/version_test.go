package cli

import (
	"io"
	"os"
	"strings"
	"testing"
)

func TestVersionPrintsLicenseNotices(t *testing.T) {
	oldVersion := appVersion
	appVersion = "0.17.0"
	defer func() { appVersion = oldVersion }()

	oldStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	printVersion()
	_ = w.Close()
	os.Stdout = oldStdout
	out, _ := io.ReadAll(r)
	_ = r.Close()

	text := string(out)
	want := []string{
		"tresor 0.17.0",
		"License: MIT (see LICENSE)",
		"Third-party licenses: see THIRD_PARTY_LICENSES",
		"WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos",
		"https://github.com/winfsp/winfsp",
	}
	for _, line := range want {
		if !strings.Contains(text, line) {
			t.Fatalf("version output missing %q: %q", line, text)
		}
	}
}

func TestVersionCommandRegistered(t *testing.T) {
	cmd, _, err := rootCmd.Find([]string{"version"})
	if err != nil {
		t.Fatalf("find version: %v", err)
	}
	if cmd == nil || cmd.Name() != "version" {
		t.Fatal("expected version command to be registered")
	}
}
