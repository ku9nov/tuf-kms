package cli

import (
	"bytes"
	"fmt"
	"os"

	"golang.org/x/term"
)

const passphraseEnv = "TUF_KMS_PASSPHRASE"

// Root keys are always stored encrypted. The env var exists so the command can
// run unattended; interactively we ask twice to catch typos.
func rootPassphrase(prompt string, confirm bool) ([]byte, error) {
	if v := os.Getenv(passphraseEnv); v != "" {
		return []byte(v), nil
	}

	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, fmt.Errorf("no terminal available, set %s", passphraseEnv)
	}

	fmt.Fprintf(os.Stderr, "%s: ", prompt)
	first, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, fmt.Errorf("read passphrase: %w", err)
	}
	if len(first) == 0 {
		return nil, fmt.Errorf("passphrase is empty")
	}

	if confirm {
		fmt.Fprint(os.Stderr, "Repeat passphrase: ")
		second, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return nil, fmt.Errorf("read passphrase: %w", err)
		}
		if !bytes.Equal(first, second) {
			return nil, fmt.Errorf("passphrases do not match")
		}
	}
	return first, nil
}
