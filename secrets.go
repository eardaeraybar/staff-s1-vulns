package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/zalando/go-keyring"
	"golang.org/x/term"
)

// Secrets live in the OS credential store (macOS Keychain, Windows Credential Manager), under
// service "staff". An environment variable takes precedence, for servers and tests.
const krService = "staff"

var secretEnv = map[string]string{
	"sentinelone": "STAFF_S1_TOKEN",
	"smtp":        "STAFF_SMTP_PASSWORD",
}

func secret(name string) string {
	if v := os.Getenv(secretEnv[name]); v != "" {
		return v
	}
	v, err := keyring.Get(krService, name)
	if err != nil {
		return ""
	}
	return v
}

func setSecret(name string) error {
	if _, ok := secretEnv[name]; !ok {
		return fmt.Errorf("unknown secret %q (use sentinelone or smtp)", name)
	}
	fmt.Fprintf(os.Stderr, "Paste the %s secret (input hidden, empty to delete): ", name)
	var v string
	if term.IsTerminal(int(os.Stdin.Fd())) {
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return err
		}
		v = string(b)
	} else {
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		v = line
	}
	v = strings.TrimSpace(v)
	if v == "" {
		if err := keyring.Delete(krService, name); err != nil && err != keyring.ErrNotFound {
			return err
		}
		fmt.Fprintln(os.Stderr, "Deleted.")
		return nil
	}
	if err := keyring.Set(krService, name, v); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Saved to the OS credential store.")
	return nil
}
