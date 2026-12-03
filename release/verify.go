package main

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/Busnes-app/ky-primitives/hybridsig"
	"sigsum.org/sigsum-go/pkg/crypto"
	"sigsum.org/sigsum-go/pkg/policy"
	"sigsum.org/sigsum-go/pkg/proof"
)

// Trust is what a verifier pins: the release keys, their threshold and the Sigsum
// policy (log key and witness quorum). It must match src/config/pins.ts.
type Trust struct {
	Keys      []*hybridsig.PublicKey
	Threshold int
	Policy    *policy.Policy
}

func readPolicy(path string) (*policy.Policy, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return policy.ParseConfig(f)
}

func (t Trust) submitKeys() map[crypto.Hash]crypto.PublicKey {
	m := map[crypto.Hash]crypto.PublicKey{}
	for _, k := range t.Keys {
		pk := edPublic(k)
		m[crypto.HashBytes(pk[:])] = pk
	}
	return m
}

// leafChecksum is the checksum Sigsum logs for a canonical manifest:
// SHA-256(SHA-256(manifest)).
func leafChecksum(canonical []byte) crypto.Hash {
	msg := sha256.Sum256(canonical)
	return crypto.HashBytes(msg[:])
}

// VerifyEnvelope checks an envelope the way the extension does, minus the CSP and the
// rollback floor: schema, threshold hybridsig over the canonical manifest, and a Sigsum
// proof by a release key, cosigned to the policy's quorum.
func VerifyEnvelope(b []byte, t Trust) (*Manifest, error) {
	var env Envelope
	if err := decodeStrict(b, &env); err != nil {
		return nil, fmt.Errorf("envelope: %w", err)
	}
	m, err := ParseManifest(env.Manifest)
	if err != nil {
		return nil, err
	}
	canonical := m.Canonical()
	if err := verifySignatures(canonical, env.Signatures, t); err != nil {
		return nil, err
	}
	if env.LogProof == "" {
		return nil, errors.New("envelope has no Sigsum log proof")
	}
	var sp proof.SigsumProof
	if err := sp.FromASCII(strings.NewReader(env.LogProof)); err != nil {
		return nil, fmt.Errorf("log proof: %w", err)
	}
	msg := crypto.Hash(sha256.Sum256(canonical))
	if err := sp.Verify(&msg, t.submitKeys(), t.Policy); err != nil {
		return nil, fmt.Errorf("log proof: %w", err)
	}
	return m, nil
}

func verifySignatures(canonical []byte, sigs []Signature, t Trust) error {
	if t.Threshold < 1 || t.Threshold > len(t.Keys) {
		return errors.New("threshold must be between 1 and the number of release keys")
	}
	ok := map[string]bool{}
	for _, s := range sigs {
		raw, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil {
			continue
		}
		for _, k := range t.Keys {
			if k.ID() == s.KeyID && k.Verify(releaseDomain, canonical, raw) == nil {
				ok[s.KeyID] = true
			}
		}
	}
	if len(ok) < t.Threshold {
		return fmt.Errorf("release signatures: %d valid, %d required", len(ok), t.Threshold)
	}
	return nil
}
