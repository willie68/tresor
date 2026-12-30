package tresor

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func rewriteContainerIndex(t *testing.T, containerPath, password string, mutate func(*archiveIndex)) {
	t.Helper()
	hdr, index, footer, err := readContainerIndex(containerPath, password)
	if err != nil {
		t.Fatalf("read container index: %v", err)
	}
	mutate(&index)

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
	if _, err := f.Seek(int64(footer.IndexOffset), 0); err != nil {
		t.Fatalf("seek index: %v", err)
	}
	if err := writeContainerIndex(f, aead, index); err != nil {
		t.Fatalf("rewrite index: %v", err)
	}
}

func encryptSampleTree(t *testing.T, password string) {
	t.Helper()
	mustWriteFile(t, filepath.Join("src", "note.txt"), []byte("note-content"))
	mustWriteFile(t, filepath.Join("src", "nested", "leaf.txt"), []byte("leaf-content"))
	if err := Encrypt(EncryptOptions{
		Password:      password,
		ContainerPath: "vault.tre",
		Inputs:        []string{"src"},
	}); err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
}

func TestSafeOutputPath(t *testing.T) {
	ok, err := safeOutputPath("src/nested/note.txt")
	if err != nil {
		t.Fatalf("valid path rejected: %v", err)
	}
	if ok != filepath.FromSlash("src/nested/note.txt") {
		t.Fatalf("unexpected cleaned path %q", ok)
	}

	cases := []struct {
		path string
		want string
	}{
		{path: "", want: "invalid empty path"},
		{path: "   ", want: "invalid empty path"},
		{path: "../escaped.txt", want: "invalid path traversal"},
		{path: "src/../../escaped.txt", want: "invalid path traversal"},
		{path: "..", want: "invalid path traversal"},
	}
	for _, tc := range cases {
		_, err := safeOutputPath(tc.path)
		if err == nil {
			t.Fatalf("expected %q to be rejected", tc.path)
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("path %q: unexpected error %v", tc.path, err)
		}
	}

	abs := filepath.Join(t.TempDir(), "abs.txt")
	_, err = safeOutputPath(filepath.ToSlash(abs))
	if err == nil {
		t.Fatal("expected absolute path to be rejected")
	}
	if !strings.Contains(err.Error(), "invalid absolute path") {
		t.Fatalf("unexpected absolute path error: %v", err)
	}
}

func TestDecryptRequiresInputs(t *testing.T) {
	err := Decrypt(DecryptOptions{ContainerPath: "vault.tre"})
	if err == nil || !strings.Contains(err.Error(), "password is required") {
		t.Fatalf("expected missing password error, got %v", err)
	}
	err = Decrypt(DecryptOptions{Password: "pw"})
	if err == nil || !strings.Contains(err.Error(), "container file is required") {
		t.Fatalf("expected missing container error, got %v", err)
	}
}

func TestDecryptRejectsPathTraversal(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		encryptSampleTree(t, "pw-decrypt-trav")
		rewriteContainerIndex(t, "vault.tre", "pw-decrypt-trav", func(index *archiveIndex) {
			for i := range index.Entries {
				if index.Entries[i].Path == "src/note.txt" {
					index.Entries[i].Path = "../escaped.txt"
				}
			}
		})
		if err := os.RemoveAll("src"); err != nil {
			t.Fatalf("remove src: %v", err)
		}

		err := Decrypt(DecryptOptions{
			Password:      "pw-decrypt-trav",
			ContainerPath: "vault.tre",
			OnFileConflict: func(string) (FileConflictAction, error) {
				return ConflictOverwrite, nil
			},
		})
		if err == nil {
			t.Fatal("expected decrypt to reject a traversal path")
		}
		if !strings.Contains(err.Error(), "invalid path traversal") {
			t.Fatalf("unexpected error: %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(tempDir, "..", "escaped.txt")); !os.IsNotExist(statErr) {
			t.Fatal("decrypt wrote outside the working directory")
		}
	})
}

func TestDecryptRejectsAbsolutePath(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		encryptSampleTree(t, "pw-decrypt-abs")
		abs := filepath.ToSlash(filepath.Join(tempDir, "abs-out.txt"))
		rewriteContainerIndex(t, "vault.tre", "pw-decrypt-abs", func(index *archiveIndex) {
			for i := range index.Entries {
				if index.Entries[i].Path == "src/note.txt" {
					index.Entries[i].Path = abs
				}
			}
		})
		if err := os.RemoveAll("src"); err != nil {
			t.Fatalf("remove src: %v", err)
		}

		err := Decrypt(DecryptOptions{
			Password:      "pw-decrypt-abs",
			ContainerPath: "vault.tre",
		})
		if err == nil {
			t.Fatal("expected decrypt to reject an absolute path")
		}
		if !strings.Contains(err.Error(), "invalid absolute path") {
			t.Fatalf("unexpected error: %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(tempDir, "abs-out.txt")); statErr == nil {
			t.Fatal("decrypt wrote to an absolute container path")
		}
	})
}

func TestDecryptRejectsUnknownEntryType(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		encryptSampleTree(t, "pw-unknown-type")
		rewriteContainerIndex(t, "vault.tre", "pw-unknown-type", func(index *archiveIndex) {
			for i := range index.Entries {
				if index.Entries[i].Path == "src/note.txt" {
					index.Entries[i].Type = 99
				}
			}
		})
		if err := os.RemoveAll("src"); err != nil {
			t.Fatalf("remove src: %v", err)
		}

		err := Decrypt(DecryptOptions{
			Password:      "pw-unknown-type",
			ContainerPath: "vault.tre",
		})
		if err == nil {
			t.Fatal("expected decrypt to reject an unknown entry type")
		}
		if !strings.Contains(err.Error(), "unknown entry type") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestDecryptRejectsInvalidChunkSizeInIndex(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		encryptSampleTree(t, "pw-chunk")
		rewriteContainerIndex(t, "vault.tre", "pw-chunk", func(index *archiveIndex) {
			index.ChunkSize = 1
		})

		err := Decrypt(DecryptOptions{
			Password:      "pw-chunk",
			ContainerPath: "vault.tre",
		})
		if err == nil {
			t.Fatal("expected decrypt to reject an invalid chunk size")
		}
		if !strings.Contains(err.Error(), "invalid chunk size") {
			t.Fatalf("unexpected error: %v", err)
		}

		_, listErr := List(ListOptions{Password: "pw-chunk", ContainerPath: "vault.tre"})
		if listErr == nil || !strings.Contains(listErr.Error(), "invalid chunk size") {
			t.Fatalf("expected list to reject invalid chunk size, got %v", listErr)
		}

		extractErr := Extract(ExtractOptions{
			Password:      "pw-chunk",
			ContainerPath: "vault.tre",
			ExtractPath:   "src/note.txt",
		})
		if extractErr == nil || !strings.Contains(extractErr.Error(), "invalid chunk size") {
			t.Fatalf("expected extract to reject invalid chunk size, got %v", extractErr)
		}
	})
}

func TestDecryptRejectsOversizedCompressedPayload(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		original := bytes.Repeat([]byte("gzip-bomb-guard"), 2048)
		mustWriteFile(t, filepath.Join("src", "plain.txt"), original)
		if err := Encrypt(EncryptOptions{
			Password:      "pw-gzip-bomb",
			ContainerPath: "vault.tre",
			Inputs:        []string{"src"},
		}); err != nil {
			t.Fatalf("encrypt failed: %v", err)
		}

		rewriteContainerIndex(t, "vault.tre", "pw-gzip-bomb", func(index *archiveIndex) {
			for i := range index.Entries {
				if index.Entries[i].Path == "src/plain.txt" {
					if !index.Entries[i].Compressed {
						t.Fatal("expected sample file to be stored compressed")
					}
					index.Entries[i].Size = 1
				}
			}
		})
		if err := os.RemoveAll("src"); err != nil {
			t.Fatalf("remove src: %v", err)
		}

		err := Decrypt(DecryptOptions{
			Password:      "pw-gzip-bomb",
			ContainerPath: "vault.tre",
		})
		if err == nil {
			t.Fatal("expected decrypt to reject oversized decompressed data")
		}
		if !strings.Contains(err.Error(), "decompress") && !strings.Contains(err.Error(), "exceeds declared size") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestDecryptFailsWhenSidecarMissing(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		mustWriteFile(t, filepath.Join("src", "file1.txt"), bytes.Repeat([]byte("abcdefghij"), 10000))
		mustWriteFile(t, filepath.Join("src", "file2.txt"), bytes.Repeat([]byte("zyxwvutsrq"), 5000))
		if err := Encrypt(EncryptOptions{
			Password:         "pw-sidecar",
			ContainerPath:    "vault.tre",
			Inputs:           []string{"src"},
			MaxContainerSize: 8 * 1024,
		}); err != nil {
			t.Fatalf("encrypt failed: %v", err)
		}
		if _, err := os.Stat("vault.tre.000"); err != nil {
			t.Fatalf("expected sidecar container: %v", err)
		}
		if err := os.Remove("vault.tre.000"); err != nil {
			t.Fatalf("remove sidecar: %v", err)
		}
		if err := os.RemoveAll("src"); err != nil {
			t.Fatalf("remove src: %v", err)
		}

		err := Decrypt(DecryptOptions{
			Password:      "pw-sidecar",
			ContainerPath: "vault.tre",
		})
		if err == nil {
			t.Fatal("expected decrypt to fail when a sidecar container is missing")
		}
	})
}

func TestReadHeaderRejectsInvalidMagicAndVersion(t *testing.T) {
	valid := containerHeader{
		Magic:       headerMagic,
		Version:     containerVersion,
		KDFMemoryKB: kdfMemoryKB,
		KDFTime:     kdfIterations,
		KDFThreads:  kdfParallelism,
	}
	copy(valid.Salt[:], []byte("0123456789abcdef"))

	t.Run("invalid magic", func(t *testing.T) {
		h := valid
		h.Magic = 0
		buf := &bytes.Buffer{}
		if err := writeHeader(buf, h); err != nil {
			t.Fatalf("write header: %v", err)
		}
		_, err := readHeader(bytes.NewReader(buf.Bytes()))
		if err == nil || !strings.Contains(err.Error(), "invalid container magic") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("unsupported version", func(t *testing.T) {
		h := valid
		h.Version = 99
		buf := &bytes.Buffer{}
		if err := writeHeader(buf, h); err != nil {
			t.Fatalf("write header: %v", err)
		}
		_, err := readHeader(bytes.NewReader(buf.Bytes()))
		if err == nil || !strings.Contains(err.Error(), "unsupported container version") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("truncated header", func(t *testing.T) {
		_, err := readHeader(bytes.NewReader([]byte{1, 2, 3}))
		if err == nil {
			t.Fatal("expected truncated header to fail")
		}
	})
}

func TestReadFooterRejectsMalformedContainers(t *testing.T) {
	t.Run("too small", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "tiny.tre")
		if err := os.WriteFile(path, []byte("short"), 0o644); err != nil {
			t.Fatalf("write file: %v", err)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatalf("open file: %v", err)
		}
		defer func() { _ = f.Close() }()
		_, err = readFooter(f)
		if err == nil || !strings.Contains(err.Error(), "container is too small") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("invalid magic", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "bad-footer.tre")
		f, err := os.Create(path)
		if err != nil {
			t.Fatalf("create file: %v", err)
		}
		if _, err := f.Write(make([]byte, 64)); err != nil {
			_ = f.Close()
			t.Fatalf("write padding: %v", err)
		}
		if err := writeFooter(f, containerFooter{Magic: 0, IndexOffset: 31, IndexLength: 16}); err != nil {
			_ = f.Close()
			t.Fatalf("write footer: %v", err)
		}
		if err := f.Close(); err != nil {
			t.Fatalf("close file: %v", err)
		}

		in, err := os.Open(path)
		if err != nil {
			t.Fatalf("open file: %v", err)
		}
		defer func() { _ = in.Close() }()
		_, err = readFooter(in)
		if err == nil || !strings.Contains(err.Error(), "invalid footer magic") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestEncryptRequiresInputsAndValidMode(t *testing.T) {
	err := Encrypt(EncryptOptions{ContainerPath: "vault.tre", Inputs: []string{"src"}})
	if err == nil || !strings.Contains(err.Error(), "password is required") {
		t.Fatalf("expected missing password error, got %v", err)
	}
	err = Encrypt(EncryptOptions{Password: "pw", Inputs: []string{"src"}})
	if err == nil || !strings.Contains(err.Error(), "container file is required") {
		t.Fatalf("expected missing container error, got %v", err)
	}
	err = Encrypt(EncryptOptions{Password: "pw", ContainerPath: "vault.tre"})
	if err == nil || !strings.Contains(err.Error(), "at least one input path") {
		t.Fatalf("expected missing input error, got %v", err)
	}
	err = Encrypt(EncryptOptions{
		Password:      "pw",
		ContainerPath: "vault.tre",
		Inputs:        []string{"src"},
		IfExists:      "replace",
	})
	if err == nil || !strings.Contains(err.Error(), "invalid if-exists mode") {
		t.Fatalf("expected invalid if-exists error, got %v", err)
	}
}

func TestEncryptRejectsPathOutsideWorkingDirectory(t *testing.T) {
	parent := t.TempDir()
	work := filepath.Join(parent, "work")
	if err := os.Mkdir(work, 0o755); err != nil {
		t.Fatalf("mkdir work: %v", err)
	}
	outside := filepath.Join(parent, "outside.txt")
	if err := os.WriteFile(outside, []byte("outside"), 0o644); err != nil {
		t.Fatalf("write outside file: %v", err)
	}

	withWorkingDir(t, work, func() {
		err := Encrypt(EncryptOptions{
			Password:      "pw-outside",
			ContainerPath: "vault.tre",
			Inputs:        []string{outside},
		})
		if err == nil {
			t.Fatal("expected encrypt to reject a path outside the working directory")
		}
		if !strings.Contains(err.Error(), "outside working directory") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestEncryptAppendConflictRename(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		mustWriteFile(t, filepath.Join("src", "same.txt"), []byte("OLD"))
		if err := Encrypt(EncryptOptions{
			Password:      "pw-append-rename",
			ContainerPath: "vault.tre",
			Inputs:        []string{"src"},
		}); err != nil {
			t.Fatalf("initial encrypt failed: %v", err)
		}

		mustWriteFile(t, filepath.Join("src", "same.txt"), []byte("NEW"))
		if err := Encrypt(EncryptOptions{
			Password:      "pw-append-rename",
			ContainerPath: "vault.tre",
			Inputs:        []string{"src"},
			IfExists:      "append",
			OnFileConflict: func(string) (FileConflictAction, error) {
				return ConflictRename, nil
			},
		}); err != nil {
			t.Fatalf("append rename failed: %v", err)
		}

		if err := os.RemoveAll("src"); err != nil {
			t.Fatalf("remove src: %v", err)
		}
		if err := Decrypt(DecryptOptions{
			Password:      "pw-append-rename",
			ContainerPath: "vault.tre",
		}); err != nil {
			t.Fatalf("decrypt failed: %v", err)
		}

		assertFileContent(t, filepath.Join("src", "same.txt"), []byte("OLD"))
		assertFileContent(t, filepath.Join("src", "same (0001).txt"), []byte("NEW"))
	})
}

func TestListAndExtractRejectInvalidKDFParams(t *testing.T) {
	containerPath := filepath.Join(t.TempDir(), "bad.tre")
	hdr := containerHeader{
		Magic:       headerMagic,
		Version:     containerVersion,
		KDFMemoryKB: 1 << 30,
		KDFTime:     kdfIterations,
		KDFThreads:  kdfParallelism,
	}
	copy(hdr.Salt[:], []byte("0123456789abcdef"))

	f, err := os.Create(containerPath)
	if err != nil {
		t.Fatalf("create container: %v", err)
	}
	if err := writeHeader(f, hdr); err != nil {
		_ = f.Close()
		t.Fatalf("write header: %v", err)
	}
	if err := writeFooter(f, containerFooter{Magic: footerMagic, IndexOffset: uint64(headerSize), IndexLength: 16}); err != nil {
		_ = f.Close()
		t.Fatalf("write footer: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close container: %v", err)
	}

	_, err = List(ListOptions{Password: "secret", ContainerPath: containerPath})
	if err == nil || !strings.Contains(err.Error(), "invalid KDF parameters") {
		t.Fatalf("expected list to reject invalid KDF parameters, got %v", err)
	}

	err = Extract(ExtractOptions{
		Password:      "secret",
		ContainerPath: containerPath,
		ExtractPath:   "src/note.txt",
	})
	if err == nil || !strings.Contains(err.Error(), "invalid KDF parameters") {
		t.Fatalf("expected extract to reject invalid KDF parameters, got %v", err)
	}
}

func TestExtractRejectsOversizedCompressedPayload(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		original := bytes.Repeat([]byte("gzip-bomb-guard"), 2048)
		mustWriteFile(t, filepath.Join("src", "plain.txt"), original)
		if err := Encrypt(EncryptOptions{
			Password:      "pw-gzip-extract",
			ContainerPath: "vault.tre",
			Inputs:        []string{"src"},
		}); err != nil {
			t.Fatalf("encrypt failed: %v", err)
		}

		rewriteContainerIndex(t, "vault.tre", "pw-gzip-extract", func(index *archiveIndex) {
			for i := range index.Entries {
				if index.Entries[i].Path == "src/plain.txt" {
					if !index.Entries[i].Compressed {
						t.Fatal("expected sample file to be stored compressed")
					}
					index.Entries[i].Size = 1
				}
			}
		})

		err := Extract(ExtractOptions{
			Password:      "pw-gzip-extract",
			ContainerPath: "vault.tre",
			ExtractPath:   "src/plain.txt",
			OnFileConflict: func(string) (FileConflictAction, error) {
				return ConflictOverwrite, nil
			},
		})
		if err == nil {
			t.Fatal("expected extract to reject oversized decompressed data")
		}
	})
}

func TestListRequiresInputsAndFilter(t *testing.T) {
	_, err := List(ListOptions{ContainerPath: "vault.tre"})
	if err == nil || !strings.Contains(err.Error(), "password is required") {
		t.Fatalf("expected missing password error, got %v", err)
	}
	_, err = List(ListOptions{Password: "pw"})
	if err == nil || !strings.Contains(err.Error(), "container file is required") {
		t.Fatalf("expected missing container error, got %v", err)
	}

	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		encryptSampleTree(t, "pw-list-filter")

		_, err := List(ListOptions{Password: "wrong", ContainerPath: "vault.tre"})
		if err == nil || !strings.Contains(err.Error(), "invalid password or corrupted container") {
			t.Fatalf("expected wrong password error, got %v", err)
		}

		entries, err := List(ListOptions{
			Password:      "pw-list-filter",
			ContainerPath: "vault.tre",
			Filter:        ".txt",
		})
		if err != nil {
			t.Fatalf("list failed: %v", err)
		}
		foundNote := false
		foundLeaf := false
		for _, entry := range entries {
			if entry.IsDir {
				t.Fatalf("extension filter should not return directory %q", entry.Path)
			}
			switch entry.Path {
			case "src/note.txt":
				foundNote = true
			case "src/nested/leaf.txt":
				foundLeaf = true
			}
		}
		if !foundNote || !foundLeaf {
			t.Fatalf("filtered list missing files: note=%v leaf=%v", foundNote, foundLeaf)
		}
	})
}

func TestDecryptEmptyFile(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		mustWriteFile(t, filepath.Join("src", "empty.txt"), []byte{})
		if err := Encrypt(EncryptOptions{
			Password:      "pw-empty",
			ContainerPath: "vault.tre",
			Inputs:        []string{"src"},
		}); err != nil {
			t.Fatalf("encrypt failed: %v", err)
		}
		if err := os.RemoveAll("src"); err != nil {
			t.Fatalf("remove src: %v", err)
		}
		if err := Decrypt(DecryptOptions{
			Password:      "pw-empty",
			ContainerPath: "vault.tre",
		}); err != nil {
			t.Fatalf("decrypt failed: %v", err)
		}
		assertFileContent(t, filepath.Join("src", "empty.txt"), []byte{})
	})
}

func TestCopyGunzipLimitedRejectsNegativeSize(t *testing.T) {
	if err := copyGunzipLimited(&bytes.Buffer{}, bytes.NewReader(nil), -1); err == nil {
		t.Fatal("expected negative decompressed size to be rejected")
	}
}
