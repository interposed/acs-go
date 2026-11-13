// Command acs-sign reads an ACS request envelope (JSON) on stdin, signs it
// (JCS canonicalization per RFC 8785), and writes the signed envelope to
// stdout. --secret-file signs the HMAC-SHA256 baseline; --key-pem signs the
// classical ACS-Crypto algorithm the key implies (P-256 ECDSA-P256, RSA
// RSA-PSS-SHA256). It exists so any Observed Agent shim or curl invocation can
// produce envelopes a signature-requiring guardian accepts.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"os"

	acs "github.com/interposed/acs-go/pkg/acs"
)

func run(in io.Reader, out io.Writer, keyID string, secret []byte, key crypto.Signer) error {
	raw, err := io.ReadAll(in)
	if err != nil {
		return fmt.Errorf("read stdin: %w", err)
	}
	var req acs.Request
	if err := json.Unmarshal(raw, &req); err != nil {
		return fmt.Errorf("parse envelope: %w", err)
	}
	var signed []byte
	if key != nil {
		signed, err = acs.SignRequestWith(&req, keyID, key)
	} else {
		signed, err = acs.SignRequest(&req, keyID, secret)
	}
	if err != nil {
		return fmt.Errorf("sign: %w", err)
	}
	_, err = out.Write(append(signed, '\n'))
	return err
}

// loadSigner parses a PEM private key: PKCS#8, SEC 1 (EC), or PKCS#1 (RSA).
// Only key types with an ACS algorithm are returned.
func loadSigner(pemBytes []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		switch t := k.(type) {
		case *ecdsa.PrivateKey:
			return t, nil
		case *rsa.PrivateKey:
			return t, nil
		case *mldsa.PrivateKey:
			return t, nil
		default:
			return nil, fmt.Errorf("no ACS signature algorithm for a %T key", k)
		}
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	return nil, fmt.Errorf("PEM block is not a PKCS#8, EC, or PKCS#1 private key")
}

func main() {
	fs := flag.NewFlagSet("acs-sign", flag.ExitOnError)
	keyID := fs.String("key-id", "", "key_id to record in the signature")
	secretFile := fs.String("secret-file", "", "file holding the shared HMAC secret (HMAC-SHA256 baseline)")
	keyPEM := fs.String("key-pem", "", "file holding a PEM private key (P-256 ECDSA, RSA, or ML-DSA; ACS-Crypto)")
	_ = fs.Parse(os.Args[1:])

	if *keyID == "" || (*secretFile == "") == (*keyPEM == "") {
		fmt.Fprintln(os.Stderr, "acs-sign: --key-id and exactly one of --secret-file or --key-pem are required")
		os.Exit(2)
	}
	var (
		secret []byte
		signer crypto.Signer
	)
	if *secretFile != "" {
		var err error
		if secret, err = os.ReadFile(*secretFile); err != nil {
			fmt.Fprintf(os.Stderr, "acs-sign: read secret: %v\n", err)
			os.Exit(2)
		}
	} else {
		data, err := os.ReadFile(*keyPEM)
		if err != nil {
			fmt.Fprintf(os.Stderr, "acs-sign: read key: %v\n", err)
			os.Exit(2)
		}
		if signer, err = loadSigner(data); err != nil {
			fmt.Fprintf(os.Stderr, "acs-sign: %v\n", err)
			os.Exit(2)
		}
	}
	if err := run(os.Stdin, os.Stdout, *keyID, secret, signer); err != nil {
		fmt.Fprintf(os.Stderr, "acs-sign: %v\n", err)
		os.Exit(1)
	}
}
