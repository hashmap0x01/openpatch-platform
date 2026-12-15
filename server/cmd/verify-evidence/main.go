package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/openpatch/server/internal/evidence"
)

func main() {
	packPath := flag.String("pack", "", "path to the downloaded evidence pack JSON")
	publicKey := flag.String("public-key", "", "trusted Ed25519 public key (base64 or PEM); defaults to the key embedded in the pack")
	flag.Parse()
	if *packPath == "" {
		fmt.Fprintln(os.Stderr, "usage: verify-evidence -pack evidence.json [-public-key <base64|pem>]")
		os.Exit(2)
	}
	body, err := os.ReadFile(*packPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "read pack:", err)
		os.Exit(2)
	}
	var env evidence.Envelope
	if err := json.Unmarshal(body, &env); err != nil {
		fmt.Fprintln(os.Stderr, "parse pack:", err)
		os.Exit(2)
	}
	if err := evidence.VerifyEnvelope(env, *publicKey); err != nil {
		fmt.Fprintln(os.Stderr, "VERIFY FAILED:", err)
		os.Exit(1)
	}
	fmt.Printf("VERIFY OK: format=%s key_id=%s payload_sha256=%s\n", env.Format, env.KeyID, env.PayloadSHA256)
}
