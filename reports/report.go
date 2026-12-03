package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// The sealed report and its payload, as Krotri Verify sends them (src/core/hpke.ts,
// src/core/report.ts; design §3 "Mismatch reports").

const (
	suite          = "DHKEM-X25519-HKDF-SHA256/HKDF-SHA256/AES-256-GCM"
	hpkeInfo       = "kyverify-report/1"
	maxPayload     = 4096 // the payload cap the extension enforces
	maxSealedBody  = 8192 // payload, AEAD tag and base64 overhead
	maxResources   = 16
	payloadType    = "kyverify-report/1"
	maxFieldLength = 128
)

var (
	apps     = []string{"kydrive-web", "kypost-web", "kymessages-web", "kynotes-web"}
	channels = []string{"stable", "beta"}
	browsers = []string{"chrome", "edge", "firefox"}
	kinds    = []string{
		"hash-mismatch", "csp-violation", "unlisted-path", "service-worker-controlled",
		"missing-manifest", "malformed-manifest", "invalid-signature", "invalid-sigsum-proof",
		"invalid-csp", "origin-app-mismatch", "rollback-below-floor",
	}
	reportIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
	originRe   = regexp.MustCompile(`^https://[a-z0-9.-]{1,253}(:[0-9]{1,5})?$`)
	pathRe     = regexp.MustCompile(`^/[\x21-\x7e]{0,511}$`)
	sriRe      = regexp.MustCompile(`^sha384-[A-Za-z0-9+/]{64}$`)
	versionRe  = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,32}$`)
	majorRe    = regexp.MustCompile(`^[0-9]{1,4}$`)
)

type sealedReport struct {
	Version    int    `json:"version"`
	Suite      string `json:"suite"`
	KeyID      string `json:"key_id"`
	Enc        string `json:"enc"`
	Ciphertext string `json:"ciphertext"`
}

type Resource struct {
	Path     string `json:"path"`
	Expected string `json:"expected,omitempty"`
	Observed string `json:"observed,omitempty"`
}

type Payload struct {
	Type            string     `json:"type"`
	ReportID        string     `json:"report_id"`
	Origin          string     `json:"origin"`
	App             string     `json:"app"`
	Channel         string     `json:"channel"`
	Sequence        int64      `json:"sequence"`
	Kind            string     `json:"kind"`
	Resources       []Resource `json:"resources"`
	KyverifyVersion string     `json:"kyverify_version"`
	Browser         struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"browser"`
}

// reportKey is one of the endpoint's HPKE private keys (the pinned primary or backup).
type reportKey struct {
	ID   string
	priv hpke.PrivateKey
}

func newReportKey(id string, raw []byte) (reportKey, error) {
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return reportKey{}, err
	}
	priv, err := hpke.NewDHKEMPrivateKey(k)
	if err != nil {
		return reportKey{}, err
	}
	return reportKey{id, priv}, nil
}

func decodeStrict(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.More() {
		return errors.New("trailing data")
	}
	return nil
}

// openReport decrypts a sealed report with the key it names and parses the payload.
func openReport(body []byte, keys []reportKey) (*Payload, error) {
	var s sealedReport
	if err := decodeStrict(body, &s); err != nil {
		return nil, fmt.Errorf("sealed report: %w", err)
	}
	if s.Version != 1 || s.Suite != suite {
		return nil, errors.New("unsupported version or suite")
	}
	i := slices.IndexFunc(keys, func(k reportKey) bool { return k.ID == s.KeyID })
	if i < 0 {
		return nil, errors.New("unknown key_id")
	}
	enc, err1 := base64.StdEncoding.DecodeString(s.Enc)
	ct, err2 := base64.StdEncoding.DecodeString(s.Ciphertext)
	if err1 != nil || err2 != nil {
		return nil, errors.New("bad base64")
	}
	r, err := hpke.NewRecipient(enc, keys[i].priv, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(hpkeInfo))
	if err != nil {
		return nil, errors.New("bad encapsulation")
	}
	plain, err := r.Open([]byte(hpkeInfo+":"+s.KeyID), ct)
	if err != nil {
		return nil, errors.New("does not open")
	}
	if len(plain) > maxPayload {
		return nil, errors.New("payload over 4 KiB")
	}
	var p Payload
	if err := decodeStrict(plain, &p); err != nil {
		return nil, fmt.Errorf("payload: %w", err)
	}
	if err := p.validate(); err != nil {
		return nil, fmt.Errorf("payload: %w", err)
	}
	return &p, nil
}

// validate holds the payload to exactly the §3 fields and shapes. A path carries no query
// or fragment, and the browser version is a major version only.
func (p *Payload) validate() error {
	switch {
	case p.Type != payloadType:
		return errors.New("type")
	case !reportIDRe.MatchString(p.ReportID):
		return errors.New("report_id")
	case !originRe.MatchString(p.Origin):
		return errors.New("origin")
	case !slices.Contains(apps, p.App), !slices.Contains(channels, p.Channel):
		return errors.New("app or channel")
	case p.Sequence < 0 || p.Sequence > 1<<53-1:
		return errors.New("sequence")
	case !slices.Contains(kinds, p.Kind):
		return errors.New("kind")
	case len(p.Resources) > maxResources:
		return errors.New("too many resources")
	case !versionRe.MatchString(p.KyverifyVersion):
		return errors.New("kyverify_version")
	case !slices.Contains(browsers, p.Browser.Name), !majorRe.MatchString(p.Browser.Version):
		return errors.New("browser")
	}
	for _, r := range p.Resources {
		if !pathRe.MatchString(r.Path) || strings.ContainsAny(r.Path, "?#") {
			return errors.New("resource path")
		}
		for _, h := range []string{r.Expected, r.Observed} {
			if h != "" && (len(h) > maxFieldLength || !sriRe.MatchString(h)) {
				return errors.New("resource hash")
			}
		}
	}
	return nil
}
