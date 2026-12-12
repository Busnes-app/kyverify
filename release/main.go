// Command kyverify-release signs, logs, publishes and monitors KyVerify release
// manifests (spec §1). See docs/release-signing.md and
// docs/runbooks/release-key-ceremony.md.
//
//	terminal create|backup|export|sign KEY_DIR SECOND_DIR  offline: approve in a Linux terminal
//	gui                                                  offline: Linux desktop signer
//	check   -manifest M [-rebuilt R]                      app CI: validate, and compare a rebuild
//	keygen  -out DIR                                     offline: make the release key
//	sign    -key K -manifest M -rebuilt R -out PREFIX    offline: sign a release
//	submit  -signed S -req Q -policy P -out E            online: log it in Sigsum
//	verify  -release-pub F -policy P ENVELOPE...         check envelopes like KyVerify
//	publish -release-pub F -policy P -feed DIR ENVELOPE  add a release to the feed
//	monitor -release-pub F -policy P -feed DIR [-state S]  alarm on unpublished leaves
//	pins    -release-pub F -policy P                     print the pins.ts values
package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"sigsum.org/sigsum-go/pkg/client"
	"sigsum.org/sigsum-go/pkg/crypto"
	"sigsum.org/sigsum-go/pkg/key"
	"sigsum.org/sigsum-go/pkg/proof"
	"sigsum.org/sigsum-go/pkg/requests"
	"sigsum.org/sigsum-go/pkg/submit"
)

// exitAlarm is the monitor's exit status when it finds an unpublished release leaf.
const exitAlarm = 2

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: kyverify-release gui|terminal|check|keygen|sign|submit|verify|publish|monitor|pins [flags]")
		return 1
	}
	err := dispatch(ctx, args[0], args[1:], stdout)
	if errors.Is(err, errAlarm) {
		return exitAlarm
	}
	if err != nil {
		fmt.Fprintf(stderr, "kyverify-release %s: %v\n", args[0], err)
		return 1
	}
	return 0
}

var errAlarm = errors.New("alarm")

// trustFlags adds the flags every verifying command shares.
func trustFlags(fs *flag.FlagSet) func() (Trust, error) {
	var pubs listFlag
	fs.Var(&pubs, "release-pub", "release public key file (base64); repeat for several")
	threshold := fs.Int("threshold", 1, "release signatures required")
	pol := fs.String("policy", "", "Sigsum policy file (log key and URL, witnesses, quorum)")
	return func() (Trust, error) {
		keys, err := readPublicKeys(pubs)
		if err != nil {
			return Trust{}, err
		}
		if *pol == "" {
			return Trust{}, errors.New("-policy is required")
		}
		p, err := readPolicy(*pol)
		if err != nil {
			return Trust{}, err
		}
		return Trust{keys, *threshold, p}, nil
	}
}

var desktop = func(string, []string, io.Writer) error {
	return errors.New("the offline desktop requires Linux")
}

func dispatch(ctx context.Context, cmd string, args []string, out io.Writer) error {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	switch cmd {
	case "gui", "terminal":
		return desktop(cmd, args, out)
	case "keygen":
		dir := fs.String("out", "", "directory for release.key and release.pub (must not hold them yet)")
		if err := fs.Parse(args); err != nil || *dir == "" {
			return errors.New("-out is required")
		}
		k, err := generateKey(*dir)
		if err != nil {
			return err
		}
		ed := edPublic(k.public())
		fmt.Fprintf(out, "key id:           %s\nsigsum key:       %s\nsigsum key hash:  %x\n",
			k.public().ID(), hex.EncodeToString(ed[:]), crypto.HashBytes(ed[:]))
		return nil

	case "check":
		ci := fs.String("manifest", "", "manifest to validate")
		rebuilt := fs.String("rebuilt", "", "independent rebuild's manifest; must be the same release")
		if err := fs.Parse(args); err != nil || *ci == "" {
			return errors.New("-manifest is required")
		}
		if *rebuilt == "" {
			*rebuilt = *ci
		}
		m, err := readManifestPair(*ci, *rebuilt)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "ok: %s %s sequence %s, canonical sha256 %x\n", m.App, m.Channel, m.Sequence, leafMessage(m))
		return nil

	case "sign":
		keyPath := fs.String("key", "", "private release key file")
		ci := fs.String("manifest", "", "manifest from the release CI")
		rebuilt := fs.String("rebuilt", "", "manifest from the independent rebuild")
		prefix := fs.String("out", "", "output prefix: writes PREFIX.signed.json and PREFIX.req")
		if err := fs.Parse(args); err != nil || *keyPath == "" || *ci == "" || *rebuilt == "" || *prefix == "" {
			return errors.New("-key, -manifest, -rebuilt and -out are required")
		}
		k, err := readKey(*keyPath)
		if err != nil {
			return err
		}
		m, err := readManifestPair(*ci, *rebuilt)
		if err != nil {
			return err
		}
		if err := writeSignature(k, m, *prefix); err != nil {
			return err
		}
		fmt.Fprintf(out, "signed %s %s sequence %s (min_sequence %s), commit %s\n",
			m.App, m.Channel, m.Sequence, m.MinSequence, m.Source.Commit)
		return nil

	case "submit":
		signed := fs.String("signed", "", "PREFIX.signed.json from sign")
		reqPath := fs.String("req", "", "PREFIX.req from sign")
		dest := fs.String("out", "", "envelope to write, with its log proof")
		tokenDomain := fs.String("token-domain", "", "domain for the log's Sigsum-Token rate limit (optional)")
		tokenKey := fs.String("token-key", "", "OpenSSH Ed25519 key for -token-domain (not the release key)")
		timeout := fs.Duration("timeout", 10*time.Minute, "give up after this long")
		trust := trustFlags(fs)
		if err := fs.Parse(args); err != nil || *signed == "" || *reqPath == "" || *dest == "" {
			return errors.New("-signed, -req, -out, -release-pub and -policy are required")
		}
		t, err := trust()
		if err != nil {
			return err
		}
		return submitRelease(ctx, *signed, *reqPath, *dest, *tokenDomain, *tokenKey, *timeout, t, out)

	case "verify":
		trust := trustFlags(fs)
		if err := fs.Parse(args); err != nil || fs.NArg() == 0 {
			return errors.New("give -release-pub, -policy and at least one envelope")
		}
		t, err := trust()
		if err != nil {
			return err
		}
		for _, p := range fs.Args() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			m, err := VerifyEnvelope(b, t)
			if err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
			fmt.Fprintf(out, "ok %s: %s %s sequence %s\n", p, m.App, m.Channel, m.Sequence)
		}
		return nil

	case "publish":
		feed := fs.String("feed", "", "release feed checkout")
		trust := trustFlags(fs)
		if err := fs.Parse(args); err != nil || *feed == "" || fs.NArg() != 1 {
			return errors.New("give -feed, -release-pub, -policy and one envelope")
		}
		t, err := trust()
		if err != nil {
			return err
		}
		b, err := os.ReadFile(fs.Arg(0))
		if err != nil {
			return err
		}
		m, err := Publish(*feed, b, t)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "published %s %s sequence %s\n", m.App, m.Channel, m.Sequence)
		return nil

	case "monitor":
		feed := fs.String("feed", "", "release feed checkout")
		statePath := fs.String("state", "", "state file: where the last run stopped (optional)")
		trust := trustFlags(fs)
		if err := fs.Parse(args); err != nil || *feed == "" {
			return errors.New("-feed, -release-pub and -policy are required")
		}
		t, err := trust()
		if err != nil {
			return err
		}
		known, err := KnownChecksums(*feed, t)
		if err != nil {
			return err
		}
		state, err := readState(*statePath)
		if err != nil {
			return err
		}
		alarms, err := Monitor(ctx, t, known, state, func(u string) client.Config {
			return client.Config{URL: u, UserAgent: "kyverify-release monitor"}
		}, time.Now())
		if err != nil {
			return err
		}
		if len(alarms) > 0 {
			printAlarms(out, alarms)
			return errAlarm
		}
		fmt.Fprintf(out, "ok: %d published releases, no unpublished release-key leaves\n", len(known))
		return writeState(*statePath, state)

	case "pins":
		trust := trustFlags(fs)
		if err := fs.Parse(args); err != nil {
			return err
		}
		t, err := trust()
		if err != nil {
			return err
		}
		if _, err := monitoredLogs(t.Policy); err != nil {
			return fmt.Errorf("refusing to pin a log the monitor can't watch: %w", err)
		}
		printPins(out, t)
		return nil
	}
	return fmt.Errorf("unknown command %q", cmd)
}

func submitRelease(ctx context.Context, signedPath, reqPath, dest, tokenDomain, tokenKey string, timeout time.Duration, t Trust, out io.Writer) error {
	b, err := os.ReadFile(signedPath)
	if err != nil {
		return err
	}
	var env Envelope
	if err := decodeStrict(b, &env); err != nil {
		return err
	}
	m, err := ParseManifest(env.Manifest)
	if err != nil {
		return err
	}
	if err := verifySignatures(m.Canonical(), env.Signatures, t); err != nil {
		return err
	}
	f, err := os.Open(reqPath)
	if err != nil {
		return err
	}
	var req requests.Leaf
	err = req.FromASCII(f)
	f.Close()
	if err != nil {
		return err
	}
	if want := leafMessage(m); req.Message != want {
		return errors.New("the leaf request is for a different manifest")
	}
	if _, ok := t.submitKeys()[crypto.HashBytes(req.PublicKey[:])]; !ok {
		return errors.New("the leaf request is not signed by a release key")
	}
	cfg := submit.Config{Policy: t.Policy, Timeout: timeout, UserAgent: "kyverify-release"}
	if tokenDomain != "" {
		signer, err := key.ReadPrivateKeyFile(tokenKey)
		if err != nil {
			return fmt.Errorf("-token-key: %w", err)
		}
		cfg.Domain, cfg.RateLimitSigner = tokenDomain, signer
	}
	proofs, err := submit.SubmitLeafRequests(ctx, &cfg, []requests.Leaf{req})
	if err != nil {
		return err
	}
	env.LogProof = proofText(proofs[0])
	final := marshalEnvelope(env)
	if _, err := VerifyEnvelope(final, t); err != nil {
		return fmt.Errorf("logged, but the envelope does not verify: %w", err)
	}
	if err := writeNew(dest, final, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(out, "logged %s %s sequence %s at index %d of %d\n",
		m.App, m.Channel, m.Sequence, proofs[0].Inclusion.LeafIndex, proofs[0].TreeHead.Size)
	return nil
}

func leafMessage(m *Manifest) crypto.Hash { return crypto.HashBytes(m.Canonical()) }

func proofText(p proof.SigsumProof) string {
	var b strings.Builder
	_ = p.ToASCII(&b)
	return b.String()
}

// printPins prints the values that src/config/pins.ts must carry for this trust.
func printPins(w io.Writer, t Trust) {
	fmt.Fprintln(w, "// Paste into DEFAULT_TRUST_ANCHORS in src/config/pins.ts.")
	fmt.Fprintln(w, "releasePublicKeysBase64: [")
	for _, k := range t.Keys {
		fmt.Fprintf(w, "  %q, // %s\n", base64.StdEncoding.EncodeToString(k.Bytes()), k.ID())
	}
	fmt.Fprintf(w, "],\nreleaseSignatureThreshold: %d,\n", t.Threshold)
	fmt.Fprintln(w, "sigsum: {\n  logPublicKeys: new Map([")
	for _, l := range t.Policy.GetLogs() {
		h := l.PublicKey.Hash()
		fmt.Fprintf(w, "    [%q, hexKey(%q)],\n", hex.EncodeToString(h[:]), hex.EncodeToString(l.PublicKey[:]))
	}
	fmt.Fprintln(w, "  ]),\n  witnessPublicKeys: new Map([")
	for _, wi := range t.Policy.GetWitnesses() {
		h := wi.PublicKey.Hash()
		fmt.Fprintf(w, "    [%q, hexKey(%q)],\n", hex.EncodeToString(h[:]), hex.EncodeToString(wi.PublicKey[:]))
	}
	fmt.Fprintln(w, "  ]),\n  witnessThreshold: /* the policy's quorum, as one k-of-n group */,\n},")
}

func writeSignature(k releaseKey, m *Manifest, prefix string) error {
	env, req, err := signRelease(k, m)
	if err != nil {
		return err
	}
	if err := writeNew(prefix+".signed.json", marshalEnvelope(env), 0o644); err != nil {
		return err
	}
	if err := writeNew(prefix+".req", leafRequestBytes(req), 0o644); err != nil {
		os.Remove(prefix + ".signed.json") // so a retry with the same prefix starts clean
		return err
	}
	return nil
}
