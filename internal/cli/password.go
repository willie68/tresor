package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"
)

const passwordEnvVar = "TRESOR_PASSWORD"

type passwordFlags struct {
	password string
	file     string
	stdin    bool
}

type passwordIO struct {
	stdin       io.Reader
	stderr      io.Writer
	interactive bool
	getenv      func(string) string
	readSecret  func(label string) (string, error)
}

func defaultPasswordIO() passwordIO {
	return passwordIO{
		stdin:       os.Stdin,
		stderr:      os.Stderr,
		interactive: term.IsTerminal(int(os.Stdin.Fd())),
		getenv:      os.Getenv,
		readSecret:  readPasswordPrompt,
	}
}

func addPasswordFlags(cmd *cobra.Command, flags *passwordFlags) {
	cmd.Flags().StringVarP(&flags.password, "password", "p", "", "Deprecated: password on the command line; use --password-stdin or --password-file")
	cmd.Flags().BoolVar(&flags.stdin, "password-stdin", false, "Read password from stdin")
	cmd.Flags().StringVar(&flags.file, "password-file", "", "Read password from the first line of a file")
	cmd.MarkFlagsMutuallyExclusive("password", "password-stdin", "password-file")
}

func resolveEncryptPassword(flags passwordFlags) (string, error) {
	return resolvePassword(flags, true, defaultPasswordIO())
}

func resolveDecryptPassword(flags passwordFlags) (string, error) {
	return resolvePassword(flags, false, defaultPasswordIO())
}

func resolvePassword(flags passwordFlags, confirm bool, pio passwordIO) (string, error) {
	sources := 0
	if strings.TrimSpace(flags.password) != "" {
		sources++
	}
	if flags.stdin {
		sources++
	}
	if strings.TrimSpace(flags.file) != "" {
		sources++
	}
	if sources > 1 {
		return "", errors.New("use only one of --password, --password-stdin, or --password-file")
	}

	if strings.TrimSpace(flags.password) != "" {
		fmt.Fprintln(pio.stderr, "warning: --password exposes the password in the process list and shell history; use --password-stdin or --password-file")
		return flags.password, nil
	}
	if flags.stdin {
		return readPasswordFromStdin(pio)
	}
	if strings.TrimSpace(flags.file) != "" {
		return readPasswordFromFile(flags.file)
	}
	if envPassword := strings.TrimSpace(pio.getenv(passwordEnvVar)); envPassword != "" {
		return envPassword, nil
	}

	if !pio.interactive {
		return "", errors.New("no password provided and stdin is not an interactive terminal")
	}

	if !confirm {
		return pio.readSecret("Decrypt password: ")
	}

	password, err := pio.readSecret("Encrypt password: ")
	if err != nil {
		return "", err
	}
	repeated, err := pio.readSecret("Retype password: ")
	if err != nil {
		return "", err
	}
	if password != repeated {
		return "", errors.New("passwords do not match")
	}
	return password, nil
}

func readPasswordFromStdin(pio passwordIO) (string, error) {
	if pio.interactive {
		return pio.readSecret("Password: ")
	}
	password, err := readPasswordLine(pio.stdin)
	if err != nil {
		return "", fmt.Errorf("read password from stdin: %w", err)
	}
	return password, nil
}

func readPasswordFromFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open password file: %w", err)
	}
	defer func() {
		_ = f.Close()
	}()

	password, err := readPasswordLine(f)
	if err != nil {
		return "", fmt.Errorf("read password file: %w", err)
	}
	return password, nil
}

func readPasswordLine(r io.Reader) (string, error) {
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	password := strings.TrimSpace(line)
	if password == "" {
		return "", errors.New("password must not be empty")
	}
	return password, nil
}

func readPasswordPrompt(label string) (string, error) {
	fmt.Fprint(os.Stderr, label)
	pw, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", fmt.Errorf("read password: %w", err)
	}

	password := strings.TrimSpace(string(pw))
	if password == "" {
		return "", errors.New("password must not be empty")
	}

	return password, nil
}
