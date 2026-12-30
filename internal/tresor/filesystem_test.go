package tresor

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/winfsp/cgofuse/fuse"
)

func TestReadOnlyFSReadSmallFile(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		// Create a small test file
		testData := []byte("Hello, World! This is a test file with some content.")
		mustWriteFile(t, "test.txt", testData)

		// Encrypt it into a container
		containerPath := "test.tre"
		err := Encrypt(EncryptOptions{
			Password:      "topsecret",
			ContainerPath: containerPath,
			Inputs:        []string{"test.txt"},
		})
		if err != nil {
			t.Fatalf("encrypt failed: %v", err)
		}

		// Create ReadOnlyFS without cache
		fs, err := NewReadOnlyFS(containerPath, "topsecret", 0)
		if err != nil {
			t.Fatalf("NewReadOnlyFS failed: %v", err)
		}
		defer fs.Close()

		// Test 1: Read entire file in one go
		buff := make([]byte, len(testData))
		n := fs.Read("test.txt", buff, 0, 0)
		if n < 0 {
			t.Fatalf("Read returned error: %d", n)
		}
		if n != len(testData) {
			t.Errorf("Read returned %d bytes, want %d", n, len(testData))
		}
		if !bytes.Equal(buff[:n], testData) {
			t.Errorf("Read data mismatch.\nGot:  %v\nWant: %v", buff[:n], testData)
		}

		// Test 2: Read with offset
		offset := int64(7)
		expected := testData[offset:]
		buff = make([]byte, len(expected))
		n = fs.Read("test.txt", buff, offset, 0)
		if n < 0 {
			t.Fatalf("Read at offset %d returned error: %d", offset, n)
		}
		if !bytes.Equal(buff[:n], expected) {
			t.Errorf("Read at offset %d mismatch.\nGot:  %v\nWant: %v", offset, buff[:n], expected)
		}

		// Test 3: Read partial
		offset = int64(0)
		length := 5
		expected = testData[:length]
		buff = make([]byte, length)
		n = fs.Read("test.txt", buff, offset, 0)
		if n < 0 {
			t.Fatalf("Read partial returned error: %d", n)
		}
		if !bytes.Equal(buff[:n], expected) {
			t.Errorf("Read partial mismatch.\nGot:  %v\nWant: %v", buff[:n], expected)
		}

		// Test 4: Read partial with offset
		offset = int64(7)
		length = 5
		expected = testData[offset : offset+int64(length)]
		buff = make([]byte, length)
		n = fs.Read("test.txt", buff, offset, 0)
		if n < 0 {
			t.Fatalf("Read partial with offset returned error: %d", n)
		}
		if !bytes.Equal(buff[:n], expected) {
			t.Errorf("Read partial with offset mismatch.\nGot:  %v\nWant: %v", buff[:n], expected)
		}
	})
}

func TestReadOnlyFSReadMultipleSmallFiles(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		// Create multiple small files
		testFiles := map[string][]byte{
			"file1.txt": []byte("File 1 content"),
			"file2.txt": []byte("File 2 - a bit longer"),
			"file3.txt": []byte("F3"),
		}

		for name, data := range testFiles {
			mustWriteFile(t, name, data)
		}

		// Encrypt with explicit file list
		containerPath := "test.tre"
		inputs := []string{}
		for name := range testFiles {
			inputs = append(inputs, name)
		}
		err := Encrypt(EncryptOptions{
			Password:      "topsecret",
			ContainerPath: containerPath,
			Inputs:        inputs,
		})
		if err != nil {
			t.Fatalf("encrypt failed: %v", err)
		}

		// Create ReadOnlyFS without cache
		fs, err := NewReadOnlyFS(containerPath, "topsecret", 0)
		if err != nil {
			t.Fatalf("NewReadOnlyFS failed: %v", err)
		}
		defer fs.Close()

		// Test each file
		for name, expectedData := range testFiles {
			buff := make([]byte, len(expectedData))
			n := fs.Read(name, buff, 0, 0)
			if n < 0 {
				t.Fatalf("Read %s returned error: %d", name, n)
			}
			if !bytes.Equal(buff[:n], expectedData) {
				t.Errorf("Read %s mismatch.\nGot:  %q\nWant: %q", name, buff[:n], expectedData)
			}
		}
	})
}

func TestReadOnlyFSGetAttrSmallFile(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		testData := []byte("Small file content")
		mustWriteFile(t, "small.txt", testData)

		containerPath := "test.tre"
		err := Encrypt(EncryptOptions{
			Password:      "topsecret",
			ContainerPath: containerPath,
			Inputs:        []string{"small.txt"},
		})
		if err != nil {
			t.Fatalf("encrypt failed: %v", err)
		}

		fs, err := NewReadOnlyFS(containerPath, "topsecret", 0)
		if err != nil {
			t.Fatalf("NewReadOnlyFS failed: %v", err)
		}
		defer fs.Close()

		// Try to read MORE than the file size
		buff := make([]byte, len(testData)+1000)
		n := fs.Read("small.txt", buff, 0, 0)
		if n < 0 {
			t.Fatalf("Read returned error: %d", n)
		}

		// Should only get the actual data, not padding
		if n != len(testData) {
			t.Errorf("Read returned %d bytes, expected exactly %d (no padding)", n, len(testData))
		}

		if !bytes.Equal(buff[:n], testData) {
			t.Errorf("Data mismatch.\nGot:  %q\nWant: %q", buff[:n], testData)
		}
	})
}

func TestReadOnlyFSWithCache(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		// Create test file
		testData := []byte("This is test data for cache validation.")
		mustWriteFile(t, "test.txt", testData)

		// Encrypt it
		containerPath := "test.tre"
		err := Encrypt(EncryptOptions{
			Password:      "topsecret",
			ContainerPath: containerPath,
			Inputs:        []string{"test.txt"},
		})
		if err != nil {
			t.Fatalf("encrypt failed: %v", err)
		}

		// Create ReadOnlyFS with cache (10 MB)
		fs, err := NewReadOnlyFS(containerPath, "topsecret", 10*1024*1024)
		if err != nil {
			t.Fatalf("NewReadOnlyFS failed: %v", err)
		}
		defer fs.Close()

		// First read
		buff := make([]byte, len(testData))
		n := fs.Read("test.txt", buff, 0, 0)
		if n < 0 {
			t.Fatalf("First read returned error: %d", n)
		}
		if !bytes.Equal(buff[:n], testData) {
			t.Errorf("First read mismatch.\nGot:  %v\nWant: %v", buff[:n], testData)
		}

		// Second read - should be from cache
		buff2 := make([]byte, len(testData))
		n2 := fs.Read("test.txt", buff2, 0, 0)
		if n2 < 0 {
			t.Fatalf("Second read returned error: %d", n2)
		}
		if !bytes.Equal(buff2[:n2], testData) {
			t.Errorf("Second read mismatch.\nGot:  %v\nWant: %v", buff2[:n2], testData)
		}
	})
}

func TestReadOnlyFSWithoutCache(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		// Create test file
		testData := []byte("Test data without cache.")
		mustWriteFile(t, "test.txt", testData)

		// Encrypt it
		containerPath := "test.tre"
		err := Encrypt(EncryptOptions{
			Password:      "topsecret",
			ContainerPath: containerPath,
			Inputs:        []string{"test.txt"},
		})
		if err != nil {
			t.Fatalf("encrypt failed: %v", err)
		}

		// Create ReadOnlyFS without cache (cacheSize = 0)
		fs, err := NewReadOnlyFS(containerPath, "topsecret", 0)
		if err != nil {
			t.Fatalf("NewReadOnlyFS failed: %v", err)
		}
		defer fs.Close()

		// Multiple reads without cache should still work
		for i := 0; i < 3; i++ {
			buff := make([]byte, len(testData))
			n := fs.Read("test.txt", buff, 0, 0)
			if n < 0 {
				t.Fatalf("Read %d returned error: %d", i, n)
			}
			if !bytes.Equal(buff[:n], testData) {
				t.Errorf("Read %d mismatch.\nGot:  %v\nWant: %v", i, buff[:n], testData)
			}
		}
	})
}

func TestReadOnlyFSCacheMultipleFiles(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		// Create multiple test files
		testFiles := map[string][]byte{
			"file1.txt": []byte("Content of file 1"),
			"file2.txt": []byte("Content of file 2 - with more data"),
			"file3.txt": []byte("F3"),
		}

		for name, data := range testFiles {
			mustWriteFile(t, name, data)
		}

		// Encrypt
		containerPath := "test.tre"
		inputs := []string{}
		for name := range testFiles {
			inputs = append(inputs, name)
		}
		err := Encrypt(EncryptOptions{
			Password:      "topsecret",
			ContainerPath: containerPath,
			Inputs:        inputs,
		})
		if err != nil {
			t.Fatalf("encrypt failed: %v", err)
		}

		// Create ReadOnlyFS with cache
		fs, err := NewReadOnlyFS(containerPath, "topsecret", 10*1024*1024)
		if err != nil {
			t.Fatalf("NewReadOnlyFS failed: %v", err)
		}
		defer fs.Close()

		// Read each file twice to test cache
		for name, expectedData := range testFiles {
			// First read
			buff := make([]byte, len(expectedData))
			n := fs.Read(name, buff, 0, 0)
			if n < 0 {
				t.Fatalf("First read of %s returned error: %d", name, n)
			}
			if !bytes.Equal(buff[:n], expectedData) {
				t.Errorf("First read of %s mismatch.\nGot:  %q\nWant: %q", name, buff[:n], expectedData)
			}

			// Second read (should be from cache)
			buff2 := make([]byte, len(expectedData))
			n2 := fs.Read(name, buff2, 0, 0)
			if n2 < 0 {
				t.Fatalf("Second read of %s returned error: %d", name, n2)
			}
			if !bytes.Equal(buff2[:n2], expectedData) {
				t.Errorf("Second read of %s mismatch.\nGot:  %q\nWant: %q", name, buff2[:n2], expectedData)
			}
		}
	})
}

func TestReadOnlyFSCachePartialRead(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		testData := []byte("This is a longer test file for partial read testing with cache.")
		mustWriteFile(t, "test.txt", testData)

		// Encrypt
		containerPath := "test.tre"
		err := Encrypt(EncryptOptions{
			Password:      "topsecret",
			ContainerPath: containerPath,
			Inputs:        []string{"test.txt"},
		})
		if err != nil {
			t.Fatalf("encrypt failed: %v", err)
		}

		// Create ReadOnlyFS with cache
		fs, err := NewReadOnlyFS(containerPath, "topsecret", 10*1024*1024)
		if err != nil {
			t.Fatalf("NewReadOnlyFS failed: %v", err)
		}
		defer fs.Close()

		// Partial reads at different offsets
		testCases := []struct {
			offset   int64
			expected []byte
		}{
			{0, testData[:10]},
			{5, testData[5:15]},
			{20, testData[20 : 20+10]},
		}

		for i, tc := range testCases {
			buff := make([]byte, len(tc.expected))
			n := fs.Read("test.txt", buff, tc.offset, 0)
			if n < 0 {
				t.Fatalf("Partial read %d returned error: %d", i, n)
			}
			if !bytes.Equal(buff[:n], tc.expected) {
				t.Errorf("Partial read %d mismatch.\nGot:  %q\nWant: %q", i, buff[:n], tc.expected)
			}
		}
	})
}

func TestReadOnlyFSReadCompressedFile(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		testData := bytes.Repeat([]byte("ABCDEFGH"), 2048)
		mustWriteFile(t, "compressed.txt", testData)

		containerPath := "test.tre"
		if err := Encrypt(EncryptOptions{
			Password:      "topsecret",
			ContainerPath: containerPath,
			Inputs:        []string{"compressed.txt"},
		}); err != nil {
			t.Fatalf("encrypt failed: %v", err)
		}

		fs, err := NewReadOnlyFS(containerPath, "topsecret", 0)
		if err != nil {
			t.Fatalf("NewReadOnlyFS failed: %v", err)
		}
		defer fs.Close()

		buff := make([]byte, len(testData))
		n := fs.Read("compressed.txt", buff, 0, 0)
		if n < 0 {
			t.Fatalf("Read returned error: %d", n)
		}
		if n != len(testData) {
			t.Fatalf("Read returned %d bytes, want %d", n, len(testData))
		}
		if !bytes.Equal(buff[:n], testData) {
			t.Fatal("compressed file content mismatch")
		}
	})
}

func TestReadOnlyFSRejectsInvalidKDFParams(t *testing.T) {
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

	_, err = NewReadOnlyFS(containerPath, "secret", 0)
	if err == nil {
		t.Fatal("expected mount open to reject invalid KDF parameters")
	}
	if !strings.Contains(err.Error(), "invalid KDF parameters") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestReadOnlyFSRejectsInvalidChunkSize(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		mustWriteFile(t, "secret.txt", []byte("hidden"))
		if err := Encrypt(EncryptOptions{
			Password:      "topsecret",
			ContainerPath: "test.tre",
			Inputs:        []string{"secret.txt"},
		}); err != nil {
			t.Fatalf("encrypt failed: %v", err)
		}

		rewriteContainerIndex(t, "test.tre", "topsecret", func(index *archiveIndex) {
			index.ChunkSize = 1
		})

		_, err := NewReadOnlyFS("test.tre", "topsecret", 0)
		if err == nil {
			t.Fatal("expected mount open to reject invalid chunk size")
		}
		if !strings.Contains(err.Error(), "invalid chunk size") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestReadOnlyFSRejectsOversizedCompressedPayload(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		original := bytes.Repeat([]byte("ABCDEFGH"), 2048)
		mustWriteFile(t, "compressed.txt", original)
		if err := Encrypt(EncryptOptions{
			Password:      "topsecret",
			ContainerPath: "test.tre",
			Inputs:        []string{"compressed.txt"},
		}); err != nil {
			t.Fatalf("encrypt failed: %v", err)
		}

		rewriteContainerIndex(t, "test.tre", "topsecret", func(index *archiveIndex) {
			for i := range index.Entries {
				if index.Entries[i].Path == "compressed.txt" {
					if !index.Entries[i].Compressed {
						t.Fatal("expected sample file to be stored compressed")
					}
					index.Entries[i].Size = 1
				}
			}
		})

		fs, err := NewReadOnlyFS("test.tre", "topsecret", 0)
		if err != nil {
			t.Fatalf("NewReadOnlyFS failed: %v", err)
		}
		defer fs.Close()

		n := fs.Read("compressed.txt", make([]byte, 8), 0, 0)
		if n >= 0 {
			t.Fatal("expected mount read to reject oversized decompressed data")
		}
	})
}

func TestReadOnlyFSRejectsWrongPassword(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		mustWriteFile(t, "secret.txt", []byte("hidden"))
		if err := Encrypt(EncryptOptions{
			Password:      "topsecret",
			ContainerPath: "test.tre",
			Inputs:        []string{"secret.txt"},
		}); err != nil {
			t.Fatalf("encrypt failed: %v", err)
		}

		_, err := NewReadOnlyFS("test.tre", "wrong-password", 0)
		if err == nil {
			t.Fatal("expected mount open to fail with wrong password")
		}
		if !strings.Contains(err.Error(), "invalid password or corrupted container") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestReadOnlyFSGetattrAndReaddir(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		mustWriteFile(t, filepath.Join("docs", "readme.txt"), []byte("hello-fs"))
		if err := Encrypt(EncryptOptions{
			Password:      "topsecret",
			ContainerPath: "test.tre",
			Inputs:        []string{"docs"},
		}); err != nil {
			t.Fatalf("encrypt failed: %v", err)
		}

		fs, err := NewReadOnlyFS("test.tre", "topsecret", 0)
		if err != nil {
			t.Fatalf("NewReadOnlyFS failed: %v", err)
		}
		defer fs.Close()

		var root fuse.Stat_t
		if rc := fs.Getattr("/", &root, 0); rc != 0 {
			t.Fatalf("Getattr root returned %d", rc)
		}
		if root.Mode&fuse.S_IFDIR == 0 {
			t.Fatal("root should be a directory")
		}

		var fileStat fuse.Stat_t
		if rc := fs.Getattr("/docs/readme.txt", &fileStat, 0); rc != 0 {
			t.Fatalf("Getattr file returned %d", rc)
		}
		if fileStat.Size != int64(len("hello-fs")) {
			t.Fatalf("unexpected file size %d", fileStat.Size)
		}

		if rc := fs.Getattr("/missing.txt", &fileStat, 0); rc != -fuse.ENOENT {
			t.Fatalf("missing file Getattr = %d, want ENOENT", rc)
		}

		names := map[string]bool{}
		rc := fs.Readdir("/", func(name string, stat *fuse.Stat_t, ofst int64) bool {
			names[name] = true
			return true
		}, 0, 0)
		if rc != 0 {
			t.Fatalf("Readdir root returned %d", rc)
		}
		if !names["docs"] {
			t.Fatalf("root listing missing docs: %v", names)
		}

		if errc, _ := fs.Opendir("/docs"); errc != 0 {
			t.Fatalf("Opendir docs returned %d", errc)
		}
		if errc, _ := fs.Open("/docs/readme.txt", fuse.O_RDONLY); errc != 0 {
			t.Fatalf("Open read-only returned %d", errc)
		}
	})
}

func TestReadOnlyFSRejectsWrites(t *testing.T) {
	tempDir := t.TempDir()
	withWorkingDir(t, tempDir, func() {
		mustWriteFile(t, "readme.txt", []byte("hello-fs"))
		if err := Encrypt(EncryptOptions{
			Password:      "topsecret",
			ContainerPath: "test.tre",
			Inputs:        []string{"readme.txt"},
		}); err != nil {
			t.Fatalf("encrypt failed: %v", err)
		}

		fs, err := NewReadOnlyFS("test.tre", "topsecret", 0)
		if err != nil {
			t.Fatalf("NewReadOnlyFS failed: %v", err)
		}
		defer fs.Close()

		if errc, _ := fs.Open("/readme.txt", fuse.O_WRONLY); errc != -fuse.EACCES {
			t.Fatalf("write open = %d, want EACCES", errc)
		}
		if errc, _ := fs.Create("/new.txt", fuse.O_WRONLY, 0o644); errc != -fuse.EROFS {
			t.Fatalf("Create = %d, want EROFS", errc)
		}
		if rc := fs.Write("/readme.txt", []byte("mutate"), 0, 0); rc != -fuse.EROFS {
			t.Fatalf("Write = %d, want EROFS", rc)
		}
		if rc := fs.Mkdir("/newdir", 0o755); rc != -fuse.EROFS {
			t.Fatalf("Mkdir = %d, want EROFS", rc)
		}
		if rc := fs.Unlink("/readme.txt"); rc != -fuse.EROFS {
			t.Fatalf("Unlink = %d, want EROFS", rc)
		}
		if rc := fs.Rmdir("/docs"); rc != -fuse.EROFS {
			t.Fatalf("Rmdir = %d, want EROFS", rc)
		}
		if rc := fs.Rename("/readme.txt", "/renamed.txt"); rc != -fuse.EROFS {
			t.Fatalf("Rename = %d, want EROFS", rc)
		}
		if rc := fs.Truncate("/readme.txt", 0, 0); rc != -fuse.EACCES {
			t.Fatalf("Truncate = %d, want EACCES", rc)
		}
		if rc := fs.Chmod("/readme.txt", 0o666); rc != -fuse.EACCES {
			t.Fatalf("Chmod = %d, want EACCES", rc)
		}
		if rc := fs.Access("/readme.txt", 2); rc != -fuse.EACCES {
			t.Fatalf("write Access = %d, want EACCES", rc)
		}
		if rc := fs.Read("/missing.txt", make([]byte, 4), 0, 0); rc != -fuse.ENOENT {
			t.Fatalf("missing Read = %d, want ENOENT", rc)
		}

		if _, err := os.Stat("readme.txt"); err != nil {
			t.Fatalf("original plaintext file should stay untouched: %v", err)
		}
	})
}
