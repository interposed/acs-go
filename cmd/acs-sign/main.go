// Command acs-sign reads an ACS request envelope (JSON) on stdin, signs it with
// the HMAC-SHA256 baseline (JCS canonicalization per RFC 8785), and writes the
// signed envelope to stdout. It exists so any Observed Agent shim or curl
// invocation can produce envelopes a signature-requiring guardian accepts.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	acs "github.com/interposed/acs-go/pkg/acs"
)

func run(in io.Reader, out io.Writer, keyID string, secret []byte) error {
	raw, err := io.ReadAll(in)
	if err != nil {
		return fmt.Errorf("read stdin: %w", err)
	}
	var req acs.Request
	if err := json.Unmarshal(raw, &req); err != nil {
		return fmt.Errorf("parse envelope: %w", err)
	}
	signed, err := acs.SignRequest(&req, keyID, secret)
	if err != nil {
		return fmt.Errorf("sign: %w", err)
	}
	_, err = out.Write(append(signed, '\n'))
	return err
}

func main() {
	fs := flag.NewFlagSet("acs-sign", flag.ExitOnError)
	keyID := fs.String("key-id", "", "key_id to record in the signature")
	secretFile := fs.String("secret-file", "", "file holding the shared HMAC secret")
	_ = fs.Parse(os.Args[1:])

	if *keyID == "" || *secretFile == "" {
		fmt.Fprintln(os.Stderr, "acs-sign: --key-id and --secret-file are required")
		os.Exit(2)
	}
	secret, err := os.ReadFile(*secretFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "acs-sign: read secret: %v\n", err)
		os.Exit(2)
	}
	if err := run(os.Stdin, os.Stdout, *keyID, secret); err != nil {
		fmt.Fprintf(os.Stderr, "acs-sign: %v\n", err)
		os.Exit(1)
	}
}
