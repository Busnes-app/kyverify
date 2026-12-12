package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/Busnes-app/ky-primitives/hybridsig"
	"sigsum.org/sigsum-go/pkg/crypto"
	"sigsum.org/sigsum-go/pkg/requests"
	"sigsum.org/sigsum-go/pkg/types"
)

const keyFileType = "kyverify-release-key/1"

// keyFile is the private release key: the two hybridsig seeds. It exists only on the
// owner's offline machine (docs/runbooks/release-key-ceremony.md).
type keyFile struct {
	Type        string `json:"type"`
	MLDSA65Seed string `json:"mldsa65_seed"`
	Ed25519Seed string `json:"ed25519_seed"`
}

type releaseKey struct {
	priv   *hybridsig.PrivateKey
	edSeed []byte
}

func (k releaseKey) public() *hybridsig.PublicKey { return k.priv.Public() }

// writeNew creates path with data and fails if it already exists, so no command overwrites
// a key, a signature or a feed entry. If the write fails, the partial file is removed, so a
// retry starts clean. (No temporary file and link: transfer drives are often FAT or exFAT.)
func writeNew(path string, data []byte, mode os.FileMode) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			os.Remove(path)
		}
	}()
	if _, err = f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func generateKey(dir string) (releaseKey, error) {
	priv, err := hybridsig.Generate()
	if err != nil {
		return releaseKey{}, err
	}
	_, e := priv.Seeds()
	k := releaseKey{priv, e}
	return k, storeKey(dir, k)
}

func publicBytes(k releaseKey) []byte {
	return []byte(base64.StdEncoding.EncodeToString(k.public().Bytes()) + "\n")
}

func storeKey(dir string, k releaseKey) error {
	m, e := k.priv.Seeds()
	kf, _ := json.MarshalIndent(keyFile{keyFileType, hex.EncodeToString(m), hex.EncodeToString(e)}, "", "  ")
	if err := writeNew(dir+"/release.key", append(kf, '\n'), 0o600); err != nil {
		return err
	}

	if err := writeNew(dir+"/release.pub", publicBytes(k), 0o644); err != nil {
		os.Remove(dir + "/release.key") // never leave a private key without its public key
		return err
	}
	return nil
}

func readKey(path string) (releaseKey, error) {
	st, err := os.Stat(path)
	if err != nil {
		return releaseKey{}, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return releaseKey{}, fmt.Errorf("%s is readable by other users; chmod 600 it", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return releaseKey{}, err
	}
	return decodeKey(b)
}

func decodeKey(b []byte) (releaseKey, error) {
	var kf keyFile
	if err := decodeStrict(b, &kf); err != nil || kf.Type != keyFileType {
		return releaseKey{}, fmt.Errorf("expected a %s file", keyFileType)
	}
	m, err1 := hex.DecodeString(kf.MLDSA65Seed)
	e, err2 := hex.DecodeString(kf.Ed25519Seed)
	if err1 != nil || err2 != nil {
		return releaseKey{}, errors.New("key seeds must be hex")
	}
	priv, err := hybridsig.FromSeeds(m, e)
	if err != nil {
		return releaseKey{}, err
	}
	return releaseKey{priv, e}, nil
}

// readPublicKeys reads base64 hybridsig public keys, one per file.
func readPublicKeys(paths []string) ([]*hybridsig.PublicKey, error) {
	if len(paths) == 0 {
		return nil, errors.New("at least one -release-pub is required")
	}
	var out []*hybridsig.PublicKey
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		pub, err := hybridsig.ParsePublicKey(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		out = append(out, pub)
	}
	return out, nil
}

// edPublic returns the Ed25519 half of a hybrid public key: the Sigsum submitter key.
func edPublic(p *hybridsig.PublicKey) crypto.PublicKey {
	var k crypto.PublicKey
	b := p.Bytes()
	copy(k[:], b[len(b)-crypto.PublicKeySize:])
	return k
}

// Signature is one entry of an envelope's signatures list.
type Signature struct {
	KeyID string `json:"key_id"`
	Sig   string `json:"sig"`
}

// Envelope is the signed release envelope the extension verifies (spec §1). Manifest
// holds the canonical bytes, so every copy carries exactly what was signed.
type Envelope struct {
	Manifest   json.RawMessage `json:"manifest"`
	Signatures []Signature     `json:"signatures"`
	LogProof   string          `json:"log_proof"`
}

// readManifestPair parses CI's manifest and the independent rebuild's manifest and
// refuses unless they are the same release (spec §1: sign only a byte-identical rebuild).
func readManifestPair(ciPath, rebuiltPath string) (*Manifest, error) {
	var ms [2]*Manifest
	for i, p := range []string{ciPath, rebuiltPath} {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		if ms[i], err = ParseManifest(b); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
	}
	if !bytes.Equal(ms[0].Canonical(), ms[1].Canonical()) {
		return nil, errors.New("the rebuilt manifest differs from CI's manifest; refusing to sign")
	}
	return ms[0], nil
}

// signRelease signs the canonical manifest and makes the matching Sigsum add-leaf
// request, both with the offline key. The returned envelope has no log proof yet.
func signRelease(key releaseKey, m *Manifest) (Envelope, requests.Leaf, error) {
	canonical := m.Canonical()
	sig, err := key.priv.Sign(releaseDomain, canonical)
	if err != nil {
		return Envelope{}, requests.Leaf{}, err
	}
	var seed crypto.PrivateKey
	copy(seed[:], key.edSeed)
	signer := crypto.NewEd25519Signer(&seed)
	if signer.Public() != edPublic(key.public()) {
		return Envelope{}, requests.Leaf{}, errors.New("internal: Ed25519 seed does not match the hybrid key")
	}
	msg := crypto.Hash(sha256.Sum256(canonical))
	leafSig, err := types.SignLeafMessage(signer, msg[:])
	if err != nil {
		return Envelope{}, requests.Leaf{}, err
	}
	env := Envelope{
		Manifest:   canonical,
		Signatures: []Signature{{key.public().ID(), base64.StdEncoding.EncodeToString(sig)}},
	}
	return env, requests.Leaf{Message: msg, Signature: leafSig, PublicKey: signer.Public()}, nil
}

func marshalEnvelope(e Envelope) []byte {
	b, _ := json.MarshalIndent(e, "", "  ")
	return append(b, '\n')
}

func leafRequestBytes(req requests.Leaf) []byte {
	var b bytes.Buffer
	_ = req.ToASCII(&b)
	return b.Bytes()
}
