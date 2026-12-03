package main

// Every key in this file is a TEST-ONLY key made from fixed seeds. None of them may
// ever sign a real release, act as a Sigsum log or witness, or be pinned in a build.

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/hybridsig"
	"sigsum.org/sigsum-go/pkg/api"
	"sigsum.org/sigsum-go/pkg/client"
	"sigsum.org/sigsum-go/pkg/crypto"
	"sigsum.org/sigsum-go/pkg/merkle"
	"sigsum.org/sigsum-go/pkg/requests"
	"sigsum.org/sigsum-go/pkg/server"
	token "sigsum.org/sigsum-go/pkg/submit-token"
	"sigsum.org/sigsum-go/pkg/types"
)

var update = flag.Bool("update", false, "rewrite testdata/interop")

// testLog is an in-memory Sigsum log whose tree heads carry cosignatures from the
// given witnesses.
type testLog struct {
	hide      *crypto.Hash // GetLeaves swaps this leaf for another: a lying log
	mu        sync.Mutex
	leaves    []types.Leaf
	tree      merkle.Tree
	signer    crypto.Signer
	witnesses []crypto.Signer
}

func (l *testLog) GetTreeHead(context.Context) (types.CosignedTreeHead, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	th := types.TreeHead{Size: l.tree.Size(), RootHash: l.tree.GetRootHash()}
	sth, err := th.Sign(l.signer)
	if err != nil {
		return types.CosignedTreeHead{}, err
	}
	pub := l.signer.Public()
	cth := types.CosignedTreeHead{SignedTreeHead: sth, Cosignatures: map[crypto.Hash]types.Cosignature{}}
	for _, w := range l.witnesses {
		cs, err := th.Cosign(w, types.SigsumCheckpointOrigin(&pub), uint64(time.Now().Unix()))
		if err != nil {
			return types.CosignedTreeHead{}, err
		}
		wp := w.Public()
		cth.Cosignatures[crypto.HashBytes(wp[:])] = cs
	}
	return cth, nil
}

func (l *testLog) GetInclusionProof(_ context.Context, req requests.InclusionProof) (types.InclusionProof, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	i, err := l.tree.GetLeafIndex(&req.LeafHash)
	if err != nil || i >= req.Size {
		return types.InclusionProof{}, api.ErrNotFound
	}
	path, err := l.tree.ProveInclusion(i, req.Size)
	return types.InclusionProof{LeafIndex: i, Path: path}, err
}

func (l *testLog) GetConsistencyProof(_ context.Context, req requests.ConsistencyProof) (types.ConsistencyProof, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	path, err := l.tree.ProveConsistency(req.OldSize, req.NewSize)
	return types.ConsistencyProof{Path: path}, err
}

func (l *testLog) GetLeaves(_ context.Context, req requests.Leaves) ([]types.Leaf, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if req.StartIndex >= l.tree.Size() || req.EndIndex > l.tree.Size() {
		return nil, api.ErrNotFound
	}
	out := slices.Clone(l.leaves[req.StartIndex:req.EndIndex])
	for i := range out {
		if l.hide != nil && out[i].Checksum == *l.hide {
			out[i] = l.leaves[0]
		}
	}
	return out, nil
}

func (l *testLog) AddLeaf(_ context.Context, req requests.Leaf, _ *token.SubmitHeader) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	leaf, err := req.Verify()
	if err != nil {
		return false, api.ErrForbidden
	}
	h := leaf.ToHash()
	if l.tree.AddLeafHash(&h) {
		l.leaves = append(l.leaves, leaf)
	}
	return true, nil
}

// addOther logs a leaf by some unrelated submitter, so trees have more than our leaves.
func (l *testLog) addOther(t *testing.T, n byte) {
	t.Helper()
	s := crypto.NewEd25519Signer(&crypto.PrivateKey{0xee, n})
	msg := crypto.HashBytes([]byte{n})
	sig, err := types.SignLeafMessage(s, msg[:])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.AddLeaf(context.Background(), requests.Leaf{Message: msg, Signature: sig, PublicKey: s.Public()}, nil); err != nil {
		t.Fatal(err)
	}
}

type fixture struct {
	dir     string
	log     *testLog
	url     string
	keyPath string
	pubPath string
	policy  string
	key     releaseKey
}

func seed(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

// newFixture writes a TEST-ONLY release key, a Sigsum policy with a 2-of-2 witness
// quorum, and starts an in-memory log.
func newFixture(t *testing.T, witnessesThatCosign int) *fixture {
	t.Helper()
	f := &fixture{dir: t.TempDir()}
	witnesses := []crypto.Signer{
		crypto.NewEd25519Signer(&crypto.PrivateKey{0xb1}),
		crypto.NewEd25519Signer(&crypto.PrivateKey{0xb2}),
	}
	f.log = &testLog{tree: merkle.NewTree(), signer: crypto.NewEd25519Signer(&crypto.PrivateKey{0xa1}), witnesses: witnesses[:witnessesThatCosign]}
	srv := httptest.NewServer(server.NewLog(&server.Config{}, f.log))
	t.Cleanup(srv.Close)
	f.url = srv.URL

	priv, err := hybridsig.FromSeeds(seed(0x11), seed(0x66))
	if err != nil {
		t.Fatal(err)
	}
	f.key = releaseKey{priv, seed(0x66)}
	f.keyPath = filepath.Join(f.dir, "release.key")
	kf, _ := json.Marshal(keyFile{keyFileType, hex.EncodeToString(seed(0x11)), hex.EncodeToString(seed(0x66))})
	must(t, os.WriteFile(f.keyPath, kf, 0o600))
	f.pubPath = filepath.Join(f.dir, "release.pub")
	must(t, os.WriteFile(f.pubPath, []byte(base64.StdEncoding.EncodeToString(priv.Public().Bytes())+"\n"), 0o644))

	lp := f.log.signer.Public()
	w1, w2 := witnesses[0].Public(), witnesses[1].Public()
	f.policy = filepath.Join(f.dir, "sigsum.policy")
	must(t, os.WriteFile(f.policy, fmt.Appendf(nil,
		"log %x %s\nwitness w1 %x\nwitness w2 %x\ngroup g 2 w1 w2\nquorum g\n", lp[:], f.url, w1[:], w2[:]), 0o644))
	return f
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func sri(b []byte) string {
	h := sha512.Sum384(b)
	return "sha384-" + base64.StdEncoding.EncodeToString(h[:])
}

func testManifest(seq, minSeq int) []byte {
	js := sri([]byte("console.info(\"ok\");\n"))
	m := map[string]any{
		"type":         manifestType,
		"app":          "kydrive-web",
		"version":      fmt.Sprintf("2026.12.%d", seq),
		"channel":      "stable",
		"sequence":     seq,
		"min_sequence": minSeq,
		"source":       map[string]string{"repo": "Busnes-app/kydrive-server", "commit": strings.Repeat("ab", 20)},
		"documents":    map[string]string{"/index.html": sri([]byte("<!doctype html><html><body>ok</body></html>"))},
		"files":        map[string]string{"/assets/index-3f9a.js": js, "/assets/index-77d0.css": sri([]byte("body{margin:0}\n"))},
		"csp":          "default-src 'none'; script-src '" + js + "'; style-src 'self'; img-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; frame-ancestors 'self'; form-action 'self'",
		"created":      "2026-12-01T10:00:00Z",
	}
	b, _ := json.MarshalIndent(m, "", "    ")
	return b
}

func (f *fixture) run(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(context.Background(), args, &out, &errOut)
	return code, out.String() + errOut.String()
}

func (f *fixture) trustArgs() []string {
	return []string{"-release-pub", f.pubPath, "-policy", f.policy}
}

// release signs and logs manifest bytes and returns the envelope path.
func (f *fixture) release(t *testing.T, name string, manifest []byte) string {
	t.Helper()
	mp := filepath.Join(f.dir, name+".manifest.json")
	rp := filepath.Join(f.dir, name+".rebuilt.json")
	must(t, os.WriteFile(mp, manifest, 0o644))
	// The rebuild may differ in formatting; only the canonical form must match.
	var v any
	_ = json.Unmarshal(manifest, &v)
	compact, _ := json.Marshal(v)
	must(t, os.WriteFile(rp, compact, 0o644))
	prefix := filepath.Join(f.dir, name)
	if code, out := f.run(t, "sign", "-key", f.keyPath, "-manifest", mp, "-rebuilt", rp, "-out", prefix); code != 0 {
		t.Fatalf("sign: %s", out)
	}
	env := prefix + ".envelope.json"
	args := append([]string{"submit", "-signed", prefix + ".signed.json", "-req", prefix + ".req", "-out", env, "-timeout", "20s"}, f.trustArgs()...)
	if code, out := f.run(t, args...); code != 0 {
		t.Fatalf("submit: %s", out)
	}
	return env
}

func TestSignLogPublishMonitor(t *testing.T) {
	f := newFixture(t, 2)
	f.log.addOther(t, 1)
	env1 := f.release(t, "r1", testManifest(41, 39))
	f.log.addOther(t, 2)
	env2 := f.release(t, "r2", testManifest(42, 40))
	f.log.addOther(t, 3)

	if code, out := f.run(t, append(append([]string{"verify"}, f.trustArgs()...), env1, env2)...); code != 0 {
		t.Fatalf("verify: %s", out)
	}

	feed := filepath.Join(f.dir, "feed")
	for _, e := range []string{env1, env2} {
		if code, out := f.run(t, append(append([]string{"publish", "-feed", feed}, f.trustArgs()...), e)...); code != 0 {
			t.Fatalf("publish %s: %s", e, out)
		}
	}
	var current []json.RawMessage
	b, err := os.ReadFile(filepath.Join(feed, "releases", "kydrive-web", "stable.json"))
	must(t, err)
	must(t, json.Unmarshal(b, &current))
	if len(current) != 2 {
		t.Fatalf("stable.json lists %d releases, want 2 (41 and 42 are both >= min_sequence 40)", len(current))
	}

	state := filepath.Join(f.dir, "monitor.json")
	monitor := append([]string{"monitor", "-feed", feed, "-state", state}, f.trustArgs()...)
	if code, out := f.run(t, monitor...); code != 0 {
		t.Fatalf("monitor on a clean log: %s", out)
	}

	// The release key signs and logs a manifest that is never published.
	m, err := ParseManifest(testManifest(43, 40))
	must(t, err)
	_, req, err := signRelease(f.key, m)
	must(t, err)
	if _, err := f.log.AddLeaf(context.Background(), req, nil); err != nil {
		t.Fatal(err)
	}
	f.log.addOther(t, 4)
	code, out := f.run(t, monitor...)
	if code != exitAlarm || !strings.Contains(out, "ALARM") {
		t.Fatalf("monitor must alarm on an unpublished release leaf, got %d: %s", code, out)
	}

	// From scratch (no state), the alarm still fires.
	code, _ = f.run(t, append([]string{"monitor", "-feed", feed}, f.trustArgs()...)...)
	if code != exitAlarm {
		t.Fatalf("monitor without state: exit %d, want %d", code, exitAlarm)
	}
}

func TestSignRefusesDifferentRebuild(t *testing.T) {
	f := newFixture(t, 2)
	mp, rp := filepath.Join(f.dir, "m.json"), filepath.Join(f.dir, "r.json")
	must(t, os.WriteFile(mp, testManifest(42, 40), 0o644))
	must(t, os.WriteFile(rp, testManifest(42, 39), 0o644))
	if code, out := f.run(t, "check", "-manifest", mp, "-rebuilt", rp); code == 0 || !strings.Contains(out, "differs") {
		t.Fatalf("check must refuse a differing rebuild, got %d: %s", code, out)
	}
	code, out := f.run(t, "sign", "-key", f.keyPath, "-manifest", mp, "-rebuilt", rp, "-out", filepath.Join(f.dir, "x"))
	if code == 0 || !strings.Contains(out, "differs") {
		t.Fatalf("sign must refuse a differing rebuild, got %d: %s", code, out)
	}
	if _, err := os.Stat(filepath.Join(f.dir, "x.signed.json")); err == nil {
		t.Fatal("sign wrote a signature for a differing rebuild")
	}
}

func TestSignRefusesReadableKey(t *testing.T) {
	f := newFixture(t, 2)
	must(t, os.Chmod(f.keyPath, 0o640))
	if _, err := readKey(f.keyPath); err == nil {
		t.Fatal("a group-readable release key was accepted")
	}
}

func TestKeygenNeverOverwrites(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	if code := run(context.Background(), []string{"keygen", "-out", dir}, &out, &out); code != 0 {
		t.Fatalf("keygen: %s", out.String())
	}
	first, _ := os.ReadFile(filepath.Join(dir, "release.key"))
	if st, _ := os.Stat(filepath.Join(dir, "release.key")); st.Mode().Perm() != 0o600 {
		t.Fatalf("release.key mode %v, want 0600", st.Mode().Perm())
	}
	if code := run(context.Background(), []string{"keygen", "-out", dir}, &out, &out); code == 0 {
		t.Fatal("keygen overwrote an existing key")
	}
	if again, _ := os.ReadFile(filepath.Join(dir, "release.key")); !bytes.Equal(first, again) {
		t.Fatal("release.key changed")
	}
	k, err := readKey(filepath.Join(dir, "release.key"))
	must(t, err)
	pubs, err := readPublicKeys([]string{filepath.Join(dir, "release.pub")})
	must(t, err)
	if pubs[0].ID() != k.public().ID() {
		t.Fatal("release.pub does not match release.key")
	}
}

func TestVerifyRefuses(t *testing.T) {
	f := newFixture(t, 2)
	env := f.release(t, "r", testManifest(42, 40))
	good, err := os.ReadFile(env)
	must(t, err)
	trust := func(pol string) Trust {
		keys, err := readPublicKeys([]string{f.pubPath})
		must(t, err)
		p, err := readPolicy(pol)
		must(t, err)
		return Trust{keys, 1, p}
	}
	tr := trust(f.policy)
	if _, err := VerifyEnvelope(good, tr); err != nil {
		t.Fatalf("good envelope: %v", err)
	}

	edit := func(fn func(*Envelope)) []byte {
		var e Envelope
		must(t, json.Unmarshal(good, &e))
		fn(&e)
		return marshalEnvelope(e)
	}
	cases := map[string][]byte{
		"changed manifest": edit(func(e *Envelope) {
			e.Manifest = regexp.MustCompile(`"sequence":\s*42`).ReplaceAll(e.Manifest, []byte(`"sequence": 43`))
		}),
		"no signature":  edit(func(e *Envelope) { e.Signatures = nil }),
		"no log proof":  edit(func(e *Envelope) { e.LogProof = "" }),
		"bad log proof": edit(func(e *Envelope) { e.LogProof = strings.Replace(e.LogProof, "root_hash=", "root_hash=00", 1) }),
		"wrong key id":  edit(func(e *Envelope) { e.Signatures[0].KeyID = "mldsa65+ed25519:" + strings.Repeat("0", 64) }),
	}
	for name, b := range cases {
		if bytes.Equal(b, good) {
			t.Fatalf("%s: test did not change the envelope", name)
		}
		if _, err := VerifyEnvelope(b, tr); err == nil {
			t.Errorf("%s: verified", name)
		}
	}

	// Another key, even with a valid log proof shape, is not a release key.
	other, err := hybridsig.FromSeeds(seed(0x22), seed(0x77))
	must(t, err)
	op := filepath.Join(f.dir, "other.pub")
	must(t, os.WriteFile(op, []byte(base64.StdEncoding.EncodeToString(other.Public().Bytes())), 0o644))
	keys, _ := readPublicKeys([]string{op})
	if _, err := VerifyEnvelope(good, Trust{keys, 1, tr.Policy}); err == nil {
		t.Error("verified against a key that did not sign")
	}

	// A policy that needs a third witness that never cosigned refuses the proof.
	strict, _ := os.ReadFile(f.policy)
	strictPath := filepath.Join(f.dir, "strict.policy")
	must(t, os.WriteFile(strictPath, bytes.Replace(strict, []byte("group g 2 w1 w2"),
		fmt.Appendf(nil, "witness w3 %x\ngroup g 3 w1 w2 w3", bytes.Repeat([]byte{0x33}, 32)), 1), 0o644))
	if _, err := VerifyEnvelope(good, trust(strictPath)); err == nil {
		t.Error("verified with too few cosignatures")
	}
}

func TestSubmitRefusesTooFewCosignatures(t *testing.T) {
	f := newFixture(t, 1) // only one of the two required witnesses cosigns
	mp := filepath.Join(f.dir, "m.json")
	must(t, os.WriteFile(mp, testManifest(42, 40), 0o644))
	prefix := filepath.Join(f.dir, "r")
	if code, out := f.run(t, "sign", "-key", f.keyPath, "-manifest", mp, "-rebuilt", mp, "-out", prefix); code != 0 {
		t.Fatal(out)
	}
	args := append([]string{"submit", "-signed", prefix + ".signed.json", "-req", prefix + ".req", "-out", prefix + ".env", "-timeout", "3s"}, f.trustArgs()...)
	if code, _ := f.run(t, args...); code == 0 {
		t.Fatal("submit wrote an envelope without the witness quorum")
	}
	if _, err := os.Stat(prefix + ".env"); err == nil {
		t.Fatal("envelope written")
	}
}

func TestPublishRules(t *testing.T) {
	f := newFixture(t, 2)
	feed := filepath.Join(f.dir, "feed")
	pub := func(env string) (int, string) {
		return f.run(t, append(append([]string{"publish", "-feed", feed}, f.trustArgs()...), env)...)
	}
	if code, out := pub(f.release(t, "a", testManifest(10, 5))); code != 0 {
		t.Fatal(out)
	}
	if code, _ := pub(f.release(t, "gap", testManifest(12, 5))); code == 0 {
		t.Error("published a sequence that skips one")
	}
	if code, _ := pub(f.release(t, "lower", testManifest(11, 4))); code == 0 {
		t.Error("published a lower min_sequence")
	}
	if code, out := pub(f.release(t, "b", testManifest(11, 11))); code != 0 {
		t.Fatal(out)
	}
	var current []Envelope
	b, _ := os.ReadFile(filepath.Join(feed, "releases", "kydrive-web", "stable.json"))
	must(t, json.Unmarshal(b, &current))
	if len(current) != 1 {
		t.Fatalf("after min_sequence 11, stable.json lists %d releases, want 1", len(current))
	}
}

func TestManifestRules(t *testing.T) {
	good := testManifest(42, 40)
	if _, err := ParseManifest(good); err != nil {
		t.Fatal(err)
	}
	bad := map[string]string{
		"unknown field": `"csp":`,
		"float":         `"sequence": 42,`,
		"non-ascii":     `"version": "2026.12.42"`,
		"min > seq":     `"min_sequence": 40`,
		"path query":    `"/assets/index-3f9a.js"`,
	}
	repl := map[string]string{
		"unknown field": `"extra": 1, "csp":`,
		"float":         `"sequence": 42.0,`,
		"non-ascii":     `"version": "2026.12.4é"`,
		"min > seq":     `"min_sequence": 43`,
		"path query":    `"/assets/index-3f9a.js?x=1"`,
	}
	for name, old := range bad {
		b := bytes.Replace(good, []byte(old), []byte(repl[name]), 1)
		if bytes.Equal(b, good) {
			t.Fatalf("%s: test did not change the manifest", name)
		}
		if _, err := ParseManifest(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCanonicalIsSortedCompactJSON(t *testing.T) {
	m, err := ParseManifest(testManifest(42, 40))
	must(t, err)
	c := m.Canonical()
	var v map[string]any
	must(t, json.Unmarshal(c, &v))
	again, _ := json.Marshal(v) // Go sorts map keys; HTML escaping does not apply to these strings
	if !bytes.Equal(c, again) {
		t.Fatalf("canonical form is not sorted compact JSON:\n%s\n%s", c, again)
	}
}

// TestInteropGolden pins a Go-signed, Go-logged envelope that the extension's
// TypeScript verifier checks in tests/unit/release-tools-interop.test.ts.
func TestInteropGolden(t *testing.T) {
	dir := filepath.Join("testdata", "interop")
	if *update {
		f := newFixture(t, 2)
		for i := byte(1); i <= 4; i++ {
			f.log.addOther(t, i)
		}
		env := f.release(t, "golden", testManifest(42, 39))
		f.log.addOther(t, 5)
		b, err := os.ReadFile(env)
		must(t, err)
		lp := f.log.signer.Public()
		w1, w2 := f.log.witnesses[0].Public(), f.log.witnesses[1].Public()
		policy := fmt.Sprintf("log %x\nwitness w1 %x\nwitness w2 %x\ngroup g 2 w1 w2\nquorum g\n", lp[:], w1[:], w2[:])
		must(t, os.MkdirAll(dir, 0o755))
		must(t, os.WriteFile(filepath.Join(dir, "envelope.json"), b, 0o644))
		must(t, os.WriteFile(filepath.Join(dir, "sigsum.policy"), []byte(policy), 0o644))
		pub, _ := os.ReadFile(f.pubPath)
		must(t, os.WriteFile(filepath.Join(dir, "release.pub"), pub, 0o644))
	}
	keys, err := readPublicKeys([]string{filepath.Join(dir, "release.pub")})
	must(t, err)
	p, err := readPolicy(filepath.Join(dir, "sigsum.policy"))
	must(t, err)
	b, err := os.ReadFile(filepath.Join(dir, "envelope.json"))
	must(t, err)
	if _, err := VerifyEnvelope(b, Trust{keys, 1, p}); err != nil {
		t.Fatalf("golden envelope: %v", err)
	}
}

// A log that hides a release-key leaf from get-leaves, or forks its tree, must fail the
// monitor rather than pass it.
func TestMonitorCatchesLyingLog(t *testing.T) {
	f := newFixture(t, 2)
	f.log.addOther(t, 1)
	feed := filepath.Join(f.dir, "feed")
	if code, out := f.run(t, append(append([]string{"publish", "-feed", feed}, f.trustArgs()...), f.release(t, "a", testManifest(41, 39)))...); code != 0 {
		t.Fatal(out)
	}
	state := filepath.Join(f.dir, "state.json")
	monitor := append([]string{"monitor", "-feed", feed, "-state", state}, f.trustArgs()...)
	if code, out := f.run(t, monitor...); code != 0 {
		t.Fatal(out)
	}
	clean, err := os.ReadFile(state)
	must(t, err)

	m, err := ParseManifest(testManifest(42, 39))
	must(t, err)
	_, req, err := signRelease(f.key, m)
	must(t, err)
	_, err = f.log.AddLeaf(context.Background(), req, nil)
	must(t, err)
	f.log.addOther(t, 2)
	f.log.addOther(t, 3)
	hidden := leafChecksum(m.Canonical())
	f.log.hide = &hidden
	if code, out := f.run(t, monitor...); code != 1 || !strings.Contains(out, "inclusion") {
		t.Fatalf("a log hiding a leaf must fail the monitor, got %d: %s", code, out)
	}
	f.log.hide = nil

	forked := regexp.MustCompile(`"root_hash": "[0-9a-f]{2}`).ReplaceAll(clean, []byte(`"root_hash": "00`))
	if bytes.Equal(forked, clean) {
		forked = regexp.MustCompile(`"root_hash": "[0-9a-f]{2}`).ReplaceAll(clean, []byte(`"root_hash": "11`))
	}
	must(t, os.WriteFile(state, forked, 0o644))
	if code, out := f.run(t, monitor...); code != 1 || !strings.Contains(out, "consistency") {
		t.Fatalf("a forked tree must fail the monitor, got %d: %s", code, out)
	}
}

// Every pinned log must be monitored: a log with no URL fails the monitor and pins.
func TestMonitorRefusesLogWithoutURL(t *testing.T) {
	f := newFixture(t, 2)
	feed := filepath.Join(f.dir, "feed")
	must(t, os.MkdirAll(feed, 0o755))
	pol, err := os.ReadFile(f.policy)
	must(t, err)
	extra := crypto.NewEd25519Signer(&crypto.PrivateKey{0xa2}).Public()
	must(t, os.WriteFile(f.policy, append(fmt.Appendf(nil, "log %x\n", extra[:]), pol...), 0o644))
	code, out := f.run(t, append([]string{"monitor", "-feed", feed}, f.trustArgs()...)...)
	if code != 1 || !strings.Contains(out, "no URL") {
		t.Fatalf("monitor with an unreachable pinned log: exit %d: %s", code, out)
	}
	if code, out := f.run(t, append([]string{"pins"}, f.trustArgs()...)...); code != 1 || !strings.Contains(out, "no URL") {
		t.Fatalf("pins with an unreachable log: exit %d: %s", code, out)
	}
}

// A log that stalls the monitor on an old, validly cosigned tree head must fail it.
func TestMonitorRejectsStaleTreeHead(t *testing.T) {
	f := newFixture(t, 2)
	f.log.addOther(t, 1)
	keys, err := readPublicKeys([]string{f.pubPath})
	must(t, err)
	p, err := readPolicy(f.policy)
	must(t, err)
	tr := Trust{keys, 1, p}
	cfg := func(u string) client.Config { return client.Config{URL: u} }
	if _, err := Monitor(context.Background(), tr, nil, map[string]logState{}, cfg, time.Now()); err != nil {
		t.Fatalf("fresh tree head: %v", err)
	}
	_, err = Monitor(context.Background(), tr, nil, map[string]logState{}, cfg, time.Now().Add(maxCosignatureAge+time.Hour))
	if err == nil || !strings.Contains(err.Error(), "fresh") {
		t.Fatalf("a tree head cosigned more than %v ago must fail the monitor, got %v", maxCosignatureAge, err)
	}
}

// A publish interrupted after the history entry is written can be retried with the same
// envelope; a different envelope for that sequence is refused.
func TestPublishRetry(t *testing.T) {
	f := newFixture(t, 2)
	feed := filepath.Join(f.dir, "feed")
	pub := func(env string) (int, string) {
		return f.run(t, append(append([]string{"publish", "-feed", feed}, f.trustArgs()...), env)...)
	}
	env := f.release(t, "a", testManifest(10, 5))
	if code, out := pub(env); code != 0 {
		t.Fatal(out)
	}
	channel := filepath.Join(feed, "releases", "kydrive-web", "stable.json")
	must(t, os.Remove(channel))
	if code, out := pub(env); code != 0 {
		t.Fatalf("retrying the same envelope: %s", out)
	}
	if _, err := os.Stat(channel); err != nil {
		t.Fatal("the retry did not restore the channel file")
	}
	if code, _ := pub(f.release(t, "other", testManifest(10, 6))); code == 0 {
		t.Fatal("a different envelope for a published sequence was accepted")
	}

}

// The channel file must stay within what the extension reads, and keep the newest
// release (its rollback floor) however much history is retained.
func TestChannelFitsTheExtensionLimit(t *testing.T) {
	f := newFixture(t, 2)
	feed := filepath.Join(f.dir, "feed")
	keys, _ := readPublicKeys([]string{f.pubPath})
	p, _ := readPolicy(f.policy)
	defer func(old int) { maxChannelBytes = old }(maxChannelBytes)
	for seq := 1; seq <= 6; seq++ { // all retained: min_sequence 1
		b, err := os.ReadFile(f.release(t, fmt.Sprintf("r%d", seq), testManifest(seq, 1)))
		must(t, err)
		if seq == 1 {
			alone, _ := channelBytes([]json.RawMessage{b})
			maxChannelBytes = len(alone) * 3 // room for about three releases, not six
		}
		if _, err := Publish(feed, b, Trust{keys, 1, p}); err != nil {
			t.Fatalf("publish %d: %v", seq, err)
		}
	}
	b, err := os.ReadFile(filepath.Join(feed, "releases", "kydrive-web", "stable.json"))
	must(t, err)
	if len(b) > maxChannelBytes {
		t.Fatalf("stable.json is %d bytes, over the limit %d", len(b), maxChannelBytes)
	}
	var current []Envelope
	must(t, json.Unmarshal(b, &current))
	m, err := ParseManifest(current[0].Manifest)
	must(t, err)
	if m.seq() != 6 || len(current) < 2 || len(current) >= 6 {
		t.Fatalf("want the newest (6) first and some, not all, releases; got %d first of %d", m.seq(), len(current))
	}
}

// An envelope whose one-entry channel file would already be over the limit is refused
// before the feed changes.
func TestPublishRefusesAnEnvelopeTooLargeForTheChannel(t *testing.T) {
	f := newFixture(t, 2)
	feed := filepath.Join(f.dir, "feed")
	b, err := os.ReadFile(f.release(t, "a", testManifest(10, 5)))
	must(t, err)
	keys, _ := readPublicKeys([]string{f.pubPath})
	p, _ := readPolicy(f.policy)
	alone, err := channelBytes([]json.RawMessage{b})
	must(t, err)
	defer func(old int) { maxChannelBytes = old }(maxChannelBytes)
	maxChannelBytes = len(alone) - 1
	if _, err := Publish(feed, b, Trust{keys, 1, p}); err == nil {
		t.Fatal("published an envelope whose channel file is over the limit")
	}
	if _, err := os.Stat(filepath.Join(feed, "releases")); err == nil {
		t.Fatal("the refused publish changed the feed")
	}
	maxChannelBytes = len(alone)
	if _, err := Publish(feed, b, Trust{keys, 1, p}); err != nil {
		t.Fatalf("an envelope that exactly fits: %v", err)
	}
	got, _ := os.ReadFile(filepath.Join(feed, "releases", "kydrive-web", "stable.json"))
	if len(got) != len(alone) {
		t.Fatalf("channel file is %d bytes, want %d", len(got), len(alone))
	}
}

// keygen never leaves a private key behind without its public key.
func TestKeygenLeavesNoHalfPair(t *testing.T) {
	dir := t.TempDir()
	must(t, os.WriteFile(filepath.Join(dir, "release.pub"), []byte("old\n"), 0o644))
	var out bytes.Buffer
	if code := run(context.Background(), []string{"keygen", "-out", dir}, &out, &out); code == 0 {
		t.Fatal("keygen succeeded over an existing release.pub")
	}
	if _, err := os.Stat(filepath.Join(dir, "release.key")); err == nil {
		t.Fatal("keygen left a release.key without its release.pub")
	}
}
