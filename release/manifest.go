package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The release manifest (spec §1). These rules mirror src/core/manifest.ts, so the
// signer never signs something the extension would refuse on schema grounds. The
// extension still checks the CSP against its base policy; the signer does not.

const (
	manifestType  = "kyverify-release/1"
	releaseDomain = "kyverify-release-v1"
	maxSafeInt    = 1<<53 - 1
)

var (
	apps      = []string{"kydrive-web", "kypost-web", "kymessages-web", "kynotes-web"}
	channels  = []string{"stable", "beta"}
	versionRe = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)
	repoRe    = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	commitRe  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	createdRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$`)
	sriRe     = regexp.MustCompile(`^sha384-[A-Za-z0-9+/]{64}$`)
	integerRe = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
)

type Source struct {
	Repo   string `json:"repo"`
	Commit string `json:"commit"`
}

type Manifest struct {
	Type        string            `json:"type"`
	App         string            `json:"app"`
	Version     string            `json:"version"`
	Channel     string            `json:"channel"`
	Sequence    json.Number       `json:"sequence"`
	MinSequence json.Number       `json:"min_sequence"`
	Source      Source            `json:"source"`
	Documents   map[string]string `json:"documents"`
	Files       map[string]string `json:"files"`
	CSP         string            `json:"csp"`
	Created     string            `json:"created"`
}

func decodeStrict(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	d.UseNumber()
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.More() {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

// parseInt accepts only a plain decimal integer literal in the JS safe range, so Go and
// JavaScript agree on its canonical form.
func parseInt(n json.Number, name string, min int64) (int64, error) {
	if !integerRe.MatchString(string(n)) {
		return 0, fmt.Errorf("%s must be a plain integer", name)
	}
	v, err := strconv.ParseInt(string(n), 10, 64)
	if err != nil || v < min || v > maxSafeInt {
		return 0, fmt.Errorf("%s out of range", name)
	}
	return v, nil
}

func validPath(p string) bool {
	if p == "" || len(p) > 512 || !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "?#\\") {
		return false
	}
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func checkHashes(m map[string]string, name string, max int) error {
	if len(m) == 0 || len(m) > max {
		return fmt.Errorf("%s must list 1 to %d entries", name, max)
	}
	for p, h := range m {
		if !validPath(p) {
			return fmt.Errorf("%s: invalid path %q", name, p)
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(h, "sha384-"))
		if !sriRe.MatchString(h) || err != nil || len(raw) != 48 {
			return fmt.Errorf("%s: %q is not a sha384 SRI hash", name, p)
		}
	}
	return nil
}

// printableASCII keeps every string inside the range where Go and JavaScript JSON
// canonicalisation cannot disagree (no escapes, surrogates or control characters).
func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// ParseManifest decodes and validates a release manifest.
func ParseManifest(b []byte) (*Manifest, error) {
	var m Manifest
	if err := decodeStrict(b, &m); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if err := m.validate(); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	return &m, nil
}

func (m *Manifest) validate() error {
	strs := []string{m.Type, m.App, m.Version, m.Channel, m.Source.Repo, m.Source.Commit, m.CSP, m.Created}
	for k, v := range m.Documents {
		strs = append(strs, k, v)
	}
	for k, v := range m.Files {
		strs = append(strs, k, v)
	}
	for _, s := range strs {
		if !printableASCII(s) {
			return errors.New("every string must be printable ASCII")
		}
	}
	switch {
	case m.Type != manifestType:
		return fmt.Errorf("type must be %q", manifestType)
	case !slices.Contains(apps, m.App):
		return fmt.Errorf("unknown app %q", m.App)
	case !slices.Contains(channels, m.Channel):
		return fmt.Errorf("unknown channel %q", m.Channel)
	case !versionRe.MatchString(m.Version):
		return errors.New("invalid version")
	case !repoRe.MatchString(m.Source.Repo) || !commitRe.MatchString(m.Source.Commit):
		return errors.New("source needs repo owner/name and a 40-hex commit")
	case m.CSP == "":
		return errors.New("csp is required")
	case !createdRe.MatchString(m.Created):
		return errors.New("created must be an RFC 3339 UTC time")
	}
	seq, err := parseInt(m.Sequence, "sequence", 1)
	if err != nil {
		return err
	}
	minSeq, err := parseInt(m.MinSequence, "min_sequence", 1)
	if err != nil {
		return err
	}
	if minSeq > seq {
		return errors.New("min_sequence must not exceed sequence")
	}
	if err := checkHashes(m.Documents, "documents", 64); err != nil {
		return err
	}
	return checkHashes(m.Files, "files", 512)
}

func (m *Manifest) seq() int64    { v, _ := parseInt(m.Sequence, "", 1); return v }
func (m *Manifest) minSeq() int64 { v, _ := parseInt(m.MinSequence, "", 1); return v }

// Canonical returns the RFC 8785 (JCS) bytes of a validated manifest: keys sorted, no
// whitespace. All strings are printable ASCII, so only `"` and `\` need escaping and
// byte order equals UTF-16 code-unit order.
func (m *Manifest) Canonical() []byte {
	var b strings.Builder
	str := func(s string) {
		b.WriteByte('"')
		b.WriteString(strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s))
		b.WriteByte('"')
	}
	hashes := func(h map[string]string) {
		b.WriteByte('{')
		for i, k := range slices.Sorted(maps.Keys(h)) {
			if i > 0 {
				b.WriteByte(',')
			}
			str(k)
			b.WriteByte(':')
			str(h[k])
		}
		b.WriteByte('}')
	}
	field := func(name string, first bool) {
		if !first {
			b.WriteByte(',')
		}
		str(name)
		b.WriteByte(':')
	}
	b.WriteByte('{')
	field("app", true)
	str(m.App)
	field("channel", false)
	str(m.Channel)
	field("created", false)
	str(m.Created)
	field("csp", false)
	str(m.CSP)
	field("documents", false)
	hashes(m.Documents)
	field("files", false)
	hashes(m.Files)
	field("min_sequence", false)
	b.WriteString(strconv.FormatInt(m.minSeq(), 10))
	field("sequence", false)
	b.WriteString(strconv.FormatInt(m.seq(), 10))
	field("source", false)
	b.WriteString(`{"commit":`)
	str(m.Source.Commit)
	b.WriteString(`,"repo":`)
	str(m.Source.Repo)
	b.WriteByte('}')
	field("type", false)
	str(m.Type)
	field("version", false)
	str(m.Version)
	b.WriteByte('}')
	return []byte(b.String())
}
