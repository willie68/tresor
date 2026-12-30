package tresor

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setupExtractContainer(t *testing.T) {
	t.Helper()
	mustWriteFile(t, filepath.Join("src", "root.txt"), []byte("root-content"))
	mustWriteFile(t, filepath.Join("src", "nested", "note.txt"), []byte("nested-content"))
	mustWriteFile(t, filepath.Join("src", "nested", "deep", "leaf.txt"), []byte("leaf-content"))

	if err := Encrypt(EncryptOptions{
		Password:      "pw-extract",
		ContainerPath: "vault.tre",
		Inputs:        []string{"src"},
	}); err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	if err := os.RemoveAll("src"); err != nil {
		t.Fatalf("remove src: %v", err)
	}
}

func ignoreConflicts(string) (FileConflictAction, error) {
	return ConflictIgnore, nil
}

func overwriteConflicts(string) (FileConflictAction, error) {
	return ConflictOverwrite, nil
}

func renameConflicts(string) (FileConflictAction, error) {
	return ConflictRename, nil
}

func TestExtractRequiresInputs(t *testing.T) {
	err := Extract(ExtractOptions{ContainerPath: "vault.tre", ExtractPath: "src"})
	if err == nil || !strings.Contains(err.Error(), "password is required") {
		t.Fatalf("expected missing password error, got %v", err)
	}
	err = Extract(ExtractOptions{Password: "pw", ExtractPath: "src"})
	if err == nil || !strings.Contains(err.Error(), "container file is required") {
		t.Fatalf("expected missing container error, got %v", err)
	}
	err = Extract(ExtractOptions{Password: "pw", ContainerPath: "vault.tre"})
	if err == nil || !strings.Contains(err.Error(), "extract path is required") {
		t.Fatalf("expected missing extract path error, got %v", err)
	}
}

func TestExtractSingleFileWritesBasename(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		setupExtractContainer(t)

		err := Extract(ExtractOptions{
			Password:       "pw-extract",
			ContainerPath:  "vault.tre",
			ExtractPath:    "src/nested/note.txt",
			OnFileConflict: ignoreConflicts,
			ProgressWriter: &bytes.Buffer{},
		})
		if err != nil {
			t.Fatalf("extract failed: %v", err)
		}

		assertFileContent(t, "note.txt", []byte("nested-content"))
		if _, err := os.Stat(filepath.Join("src", "nested", "note.txt")); !os.IsNotExist(err) {
			t.Fatal("single-file extract should not recreate the source directory")
		}
	})
}

func TestExtractSingleFileAcceptsBackslashPath(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		setupExtractContainer(t)

		err := Extract(ExtractOptions{
			Password:       "pw-extract",
			ContainerPath:  "vault.tre",
			ExtractPath:    `src\nested\note.txt`,
			OnFileConflict: ignoreConflicts,
		})
		if err != nil {
			t.Fatalf("extract failed: %v", err)
		}

		assertFileContent(t, "note.txt", []byte("nested-content"))
	})
}

func TestExtractDirectoryKeepsRelativePaths(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		setupExtractContainer(t)

		err := Extract(ExtractOptions{
			Password:       "pw-extract",
			ContainerPath:  "vault.tre",
			ExtractPath:    "src/nested",
			OnFileConflict: ignoreConflicts,
		})
		if err != nil {
			t.Fatalf("extract failed: %v", err)
		}

		assertFileContent(t, "note.txt", []byte("nested-content"))
		assertFileContent(t, filepath.Join("deep", "leaf.txt"), []byte("leaf-content"))
		if _, err := os.Stat("root.txt"); !os.IsNotExist(err) {
			t.Fatal("directory extract should not include files outside the extract path")
		}
	})
}

func TestExtractDirectoryForceDirsPreservesStructure(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		setupExtractContainer(t)

		err := Extract(ExtractOptions{
			Password:       "pw-extract",
			ContainerPath:  "vault.tre",
			ExtractPath:    "src",
			ForceDirs:      true,
			OnFileConflict: ignoreConflicts,
		})
		if err != nil {
			t.Fatalf("extract failed: %v", err)
		}

		assertFileContent(t, filepath.Join("src", "root.txt"), []byte("root-content"))
		assertFileContent(t, filepath.Join("src", "nested", "note.txt"), []byte("nested-content"))
		assertFileContent(t, filepath.Join("src", "nested", "deep", "leaf.txt"), []byte("leaf-content"))
	})
}

func TestExtractMissingPath(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		setupExtractContainer(t)

		err := Extract(ExtractOptions{
			Password:      "pw-extract",
			ContainerPath: "vault.tre",
			ExtractPath:   "src/missing.txt",
		})
		if err == nil {
			t.Fatal("expected error for missing extract path")
		}
		if !strings.Contains(err.Error(), "no entries found") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestExtractWrongPassword(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		setupExtractContainer(t)

		err := Extract(ExtractOptions{
			Password:      "wrong-password",
			ContainerPath: "vault.tre",
			ExtractPath:   "src/root.txt",
		})
		if err == nil {
			t.Fatal("expected extract to fail with wrong password")
		}
		if !strings.Contains(err.Error(), "invalid password or corrupted container") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestExtractConflictIgnore(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		setupExtractContainer(t)
		mustWriteFile(t, "note.txt", []byte("already-there"))

		err := Extract(ExtractOptions{
			Password:       "pw-extract",
			ContainerPath:  "vault.tre",
			ExtractPath:    "src/nested/note.txt",
			OnFileConflict: ignoreConflicts,
		})
		if err != nil {
			t.Fatalf("extract failed: %v", err)
		}

		assertFileContent(t, "note.txt", []byte("already-there"))
	})
}

func TestExtractConflictOverwrite(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		setupExtractContainer(t)
		mustWriteFile(t, "note.txt", []byte("already-there"))

		err := Extract(ExtractOptions{
			Password:       "pw-extract",
			ContainerPath:  "vault.tre",
			ExtractPath:    "src/nested/note.txt",
			OnFileConflict: overwriteConflicts,
		})
		if err != nil {
			t.Fatalf("extract failed: %v", err)
		}

		assertFileContent(t, "note.txt", []byte("nested-content"))
	})
}

func TestExtractConflictRename(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		setupExtractContainer(t)
		mustWriteFile(t, "note.txt", []byte("already-there"))

		err := Extract(ExtractOptions{
			Password:       "pw-extract",
			ContainerPath:  "vault.tre",
			ExtractPath:    "src/nested/note.txt",
			OnFileConflict: renameConflicts,
		})
		if err != nil {
			t.Fatalf("extract failed: %v", err)
		}

		assertFileContent(t, "note.txt", []byte("already-there"))
		assertFileContent(t, "note (0001).txt", []byte("nested-content"))
	})
}

func TestExtractCompressedFile(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		original := bytes.Repeat([]byte("extract-compress-me"), 2048)
		mustWriteFile(t, filepath.Join("src", "plain.txt"), original)

		if err := Encrypt(EncryptOptions{
			Password:      "pw-extract-gzip",
			ContainerPath: "vault.tre",
			Inputs:        []string{"src"},
		}); err != nil {
			t.Fatalf("encrypt failed: %v", err)
		}
		if err := os.RemoveAll("src"); err != nil {
			t.Fatalf("remove src: %v", err)
		}

		err := Extract(ExtractOptions{
			Password:       "pw-extract-gzip",
			ContainerPath:  "vault.tre",
			ExtractPath:    "src/plain.txt",
			OnFileConflict: ignoreConflicts,
		})
		if err != nil {
			t.Fatalf("extract failed: %v", err)
		}

		assertFileContent(t, "plain.txt", original)
	})
}

func TestExtractRootDirectoryKeepsRelativePaths(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		setupExtractContainer(t)

		err := Extract(ExtractOptions{
			Password:       "pw-extract",
			ContainerPath:  "vault.tre",
			ExtractPath:    "src/",
			OnFileConflict: ignoreConflicts,
		})
		if err != nil {
			t.Fatalf("extract failed: %v", err)
		}

		assertFileContent(t, "root.txt", []byte("root-content"))
		assertFileContent(t, filepath.Join("nested", "note.txt"), []byte("nested-content"))
		assertFileContent(t, filepath.Join("nested", "deep", "leaf.txt"), []byte("leaf-content"))
		if _, err := os.Stat("src"); !os.IsNotExist(err) {
			t.Fatal("directory extract without force-dirs should not recreate the source root")
		}
	})
}

func TestExtractSingleFileForceDirsKeepsFullPath(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		setupExtractContainer(t)

		err := Extract(ExtractOptions{
			Password:       "pw-extract",
			ContainerPath:  "vault.tre",
			ExtractPath:    "src/nested/note.txt",
			ForceDirs:      true,
			OnFileConflict: ignoreConflicts,
		})
		if err != nil {
			t.Fatalf("extract failed: %v", err)
		}

		assertFileContent(t, filepath.Join("src", "nested", "note.txt"), []byte("nested-content"))
		if _, err := os.Stat("note.txt"); !os.IsNotExist(err) {
			t.Fatal("force-dirs extract should keep the stored path instead of basename")
		}
	})
}

func TestExtractPrefixDoesNotMatchPartialName(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		setupExtractContainer(t)

		err := Extract(ExtractOptions{
			Password:       "pw-extract",
			ContainerPath:  "vault.tre",
			ExtractPath:    "src/nested/not",
			OnFileConflict: ignoreConflicts,
		})
		if err == nil {
			t.Fatal("expected extract to fail for a partial path")
		}
		if !strings.Contains(err.Error(), "no entries found") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestExtractMissingContainer(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		err := Extract(ExtractOptions{
			Password:       "pw-extract",
			ContainerPath:  "missing.tre",
			ExtractPath:    "src/root.txt",
			OnFileConflict: ignoreConflicts,
		})
		if err == nil {
			t.Fatal("expected error for missing container")
		}
	})
}

func TestExtractWithoutConflictHandlerWhenTargetIsFree(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		setupExtractContainer(t)

		err := Extract(ExtractOptions{
			Password:      "pw-extract",
			ContainerPath: "vault.tre",
			ExtractPath:   "src/root.txt",
		})
		if err != nil {
			t.Fatalf("extract failed: %v", err)
		}

		assertFileContent(t, "root.txt", []byte("root-content"))
	})
}

func TestExtractDefaultConflictHandlerFailsWithoutTTY(t *testing.T) {
	if isInteractiveTerminal() {
		t.Skip("interactive terminal would wait for a conflict prompt")
	}

	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		setupExtractContainer(t)
		mustWriteFile(t, "root.txt", []byte("already-there"))

		err := Extract(ExtractOptions{
			Password:      "pw-extract",
			ContainerPath: "vault.tre",
			ExtractPath:   "src/root.txt",
		})
		if err == nil {
			t.Fatal("expected extract to fail without a conflict handler")
		}
		if !strings.Contains(err.Error(), "no interactive terminal") {
			t.Fatalf("unexpected error: %v", err)
		}
		assertFileContent(t, "root.txt", []byte("already-there"))
	})
}

func TestExtractConflictHandlerError(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		setupExtractContainer(t)
		mustWriteFile(t, "note.txt", []byte("already-there"))

		err := Extract(ExtractOptions{
			Password:      "pw-extract",
			ContainerPath: "vault.tre",
			ExtractPath:   "src/nested/note.txt",
			OnFileConflict: func(string) (FileConflictAction, error) {
				return 0, errors.New("conflict cancelled")
			},
		})
		if err == nil {
			t.Fatal("expected extract to fail when the conflict handler returns an error")
		}
		if !strings.Contains(err.Error(), "conflict cancelled") {
			t.Fatalf("unexpected error: %v", err)
		}
		assertFileContent(t, "note.txt", []byte("already-there"))
	})
}

func TestExtractCannotOverwriteDirectory(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		setupExtractContainer(t)
		if err := os.Mkdir("note.txt", 0o755); err != nil {
			t.Fatalf("mkdir blocker: %v", err)
		}

		err := Extract(ExtractOptions{
			Password:       "pw-extract",
			ContainerPath:  "vault.tre",
			ExtractPath:    "src/nested/note.txt",
			OnFileConflict: overwriteConflicts,
		})
		if err == nil {
			t.Fatal("expected extract to fail when the target is a directory")
		}
		if !strings.Contains(err.Error(), "cannot overwrite directory") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestExtractFailsWhenParentIsFile(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		setupExtractContainer(t)
		mustWriteFile(t, "deep", []byte("blocker"))

		err := Extract(ExtractOptions{
			Password:       "pw-extract",
			ContainerPath:  "vault.tre",
			ExtractPath:    "src/nested",
			OnFileConflict: ignoreConflicts,
		})
		if err == nil {
			t.Fatal("expected extract to fail when a parent path is a file")
		}
		if !strings.Contains(err.Error(), "create parent directory") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestExtractForceDirsFailsWhenRootIsFile(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		setupExtractContainer(t)
		mustWriteFile(t, "src", []byte("blocker"))

		err := Extract(ExtractOptions{
			Password:       "pw-extract",
			ContainerPath:  "vault.tre",
			ExtractPath:    "src",
			ForceDirs:      true,
			OnFileConflict: ignoreConflicts,
		})
		if err == nil {
			t.Fatal("expected extract to fail when the force-dirs root is a file")
		}
		if !strings.Contains(err.Error(), "create directory") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestExtractEmptyDirectoryWithForceDirs(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		if err := os.MkdirAll(filepath.Join("src", "empty"), 0o755); err != nil {
			t.Fatalf("mkdir empty: %v", err)
		}
		mustWriteFile(t, filepath.Join("src", "root.txt"), []byte("root-content"))

		if err := Encrypt(EncryptOptions{
			Password:      "pw-extract",
			ContainerPath: "vault.tre",
			Inputs:        []string{"src"},
		}); err != nil {
			t.Fatalf("encrypt failed: %v", err)
		}
		if err := os.RemoveAll("src"); err != nil {
			t.Fatalf("remove src: %v", err)
		}

		err := Extract(ExtractOptions{
			Password:       "pw-extract",
			ContainerPath:  "vault.tre",
			ExtractPath:    "src",
			ForceDirs:      true,
			OnFileConflict: ignoreConflicts,
		})
		if err != nil {
			t.Fatalf("extract failed: %v", err)
		}

		info, err := os.Stat(filepath.Join("src", "empty"))
		if err != nil {
			t.Fatalf("empty directory was not restored: %v", err)
		}
		if !info.IsDir() {
			t.Fatal("restored empty path is not a directory")
		}
		assertFileContent(t, filepath.Join("src", "root.txt"), []byte("root-content"))
	})
}

func TestExtractMultiContainerRestoresFile(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		file1 := bytes.Repeat([]byte("abcdefghij"), 10000)
		file2 := bytes.Repeat([]byte("zyxwvutsrq"), 5000)
		mustWriteFile(t, filepath.Join("src", "file1.txt"), file1)
		mustWriteFile(t, filepath.Join("src", "file2.txt"), file2)

		if err := Encrypt(EncryptOptions{
			Password:         "pw-extract-multi",
			ContainerPath:    "vault.tre",
			Inputs:           []string{"src"},
			MaxContainerSize: 8 * 1024,
			ProgressWriter:   io.Discard,
		}); err != nil {
			t.Fatalf("encrypt failed: %v", err)
		}
		if err := os.RemoveAll("src"); err != nil {
			t.Fatalf("remove src: %v", err)
		}

		err := Extract(ExtractOptions{
			Password:       "pw-extract-multi",
			ContainerPath:  "vault.tre",
			ExtractPath:    "src",
			ForceDirs:      true,
			OnFileConflict: ignoreConflicts,
			ProgressWriter: io.Discard,
		})
		if err != nil {
			t.Fatalf("extract failed: %v", err)
		}

		assertFileContent(t, filepath.Join("src", "file1.txt"), file1)
		assertFileContent(t, filepath.Join("src", "file2.txt"), file2)
	})
}

func TestExtractTamperedPayloadFails(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		setupExtractContainer(t)

		idx, err := readDecryptedIndex("vault.tre", "pw-extract")
		if err != nil {
			t.Fatalf("read index: %v", err)
		}

		var offset int64 = -1
		for _, entry := range idx.Entries {
			if entry.Type == entryTypeFile && entry.Path == "src/nested/note.txt" {
				offset = int64(entry.DataOffset)
				break
			}
		}
		if offset < 0 {
			t.Fatal("payload offset for note.txt not found")
		}

		f, err := os.OpenFile("vault.tre", os.O_RDWR, 0)
		if err != nil {
			t.Fatalf("open container: %v", err)
		}
		buf := []byte{0}
		if _, err := f.ReadAt(buf, offset); err != nil {
			_ = f.Close()
			t.Fatalf("read payload byte: %v", err)
		}
		buf[0] ^= 0xFF
		if _, err := f.WriteAt(buf, offset); err != nil {
			_ = f.Close()
			t.Fatalf("write tampered payload: %v", err)
		}
		if err := f.Close(); err != nil {
			t.Fatalf("close container: %v", err)
		}

		err = Extract(ExtractOptions{
			Password:       "pw-extract",
			ContainerPath:  "vault.tre",
			ExtractPath:    "src/nested/note.txt",
			OnFileConflict: ignoreConflicts,
		})
		if err == nil {
			t.Fatal("expected extract to fail for tampered payload")
		}
		if _, statErr := os.Stat("note.txt"); statErr == nil {
			got, readErr := os.ReadFile("note.txt")
			if readErr == nil && bytes.Equal(got, []byte("nested-content")) {
				t.Fatal("tampered payload should not restore the original file content")
			}
		}
	})
}

func rewriteStoredPath(t *testing.T, containerPath, password, from, to string) {
	t.Helper()
	hdr, index, footer, err := readContainerIndex(containerPath, password)
	if err != nil {
		t.Fatalf("read container index: %v", err)
	}

	found := false
	for i := range index.Entries {
		if index.Entries[i].Path == from {
			index.Entries[i].Path = to
			found = true
		}
	}
	if !found {
		t.Fatalf("stored path %q not found", from)
	}

	aead, err := buildAEAD(password, hdr)
	if err != nil {
		t.Fatalf("build aead: %v", err)
	}

	f, err := os.OpenFile(containerPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open container: %v", err)
	}
	defer func() { _ = f.Close() }()

	if err := f.Truncate(int64(footer.IndexOffset)); err != nil {
		t.Fatalf("truncate container: %v", err)
	}
	if _, err := f.Seek(int64(footer.IndexOffset), io.SeekStart); err != nil {
		t.Fatalf("seek index: %v", err)
	}
	if err := writeContainerIndex(f, aead, index); err != nil {
		t.Fatalf("rewrite index: %v", err)
	}
}

func TestExtractRejectsPathTraversalWithForceDirs(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		setupExtractContainer(t)
		rewriteStoredPath(t, "vault.tre", "pw-extract", "src/nested/note.txt", "../escaped.txt")

		err := Extract(ExtractOptions{
			Password:       "pw-extract",
			ContainerPath:  "vault.tre",
			ExtractPath:    "../escaped.txt",
			ForceDirs:      true,
			OnFileConflict: ignoreConflicts,
		})
		if err == nil {
			t.Fatal("expected extract to reject a traversal path")
		}
		if !strings.Contains(err.Error(), "invalid path traversal") {
			t.Fatalf("unexpected error: %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(tempDir, "..", "escaped.txt")); !os.IsNotExist(statErr) {
			t.Fatal("traversal extract wrote outside the working directory")
		}
	})
}

func TestExtractRejectsDirectoryPathTraversalWithForceDirs(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		setupExtractContainer(t)
		rewriteStoredPath(t, "vault.tre", "pw-extract", "src/nested", "../escaped-dir")

		err := Extract(ExtractOptions{
			Password:       "pw-extract",
			ContainerPath:  "vault.tre",
			ExtractPath:    "../escaped-dir",
			ForceDirs:      true,
			OnFileConflict: ignoreConflicts,
		})
		if err == nil {
			t.Fatal("expected extract to reject a traversal directory path")
		}
		if !strings.Contains(err.Error(), "invalid path traversal") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestExtractRejectsPathTraversalInDirectoryExtract(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		setupExtractContainer(t)
		rewriteStoredPath(t, "vault.tre", "pw-extract", "src/nested/note.txt", "src/../escaped.txt")

		err := Extract(ExtractOptions{
			Password:       "pw-extract",
			ContainerPath:  "vault.tre",
			ExtractPath:    "src",
			OnFileConflict: ignoreConflicts,
		})
		if err == nil {
			t.Fatal("expected directory extract to reject a traversal path")
		}
		if !strings.Contains(err.Error(), "invalid path traversal") {
			t.Fatalf("unexpected error: %v", err)
		}
		if _, statErr := os.Stat("escaped.txt"); statErr == nil {
			t.Fatal("traversal extract wrote a file from a tampered container path")
		}
	})
}
