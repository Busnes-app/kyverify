package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
)

// Releases is what the endpoint knows of published Ky releases, read from a checkout
// of the release feed (releases/<app>/<channel>/<sequence>.json, docs/release-signing.md).
// It is a noise filter, not a trust decision: a report naming no published release, or a
// file hash that release doesn't list, is dropped (design §3, "A flood of false reports").
// Envelope signatures are checked when a release is published, not here.
type Releases map[string]map[string]string // "app/channel/sequence" -> path -> SRI hash

func releaseKey(app, channel string, seq int64) string {
	return app + "/" + channel + "/" + strconv.FormatInt(seq, 10)
}

func loadReleases(feed string) (Releases, error) {
	// A wrong -feed path must fail, not quietly match nothing and drop every report.
	if st, err := os.Stat(filepath.Join(feed, "releases")); err != nil || !st.IsDir() {
		return nil, fmt.Errorf("%s is not a release feed checkout (no releases/ directory)", feed)
	}
	files, err := filepath.Glob(filepath.Join(feed, "releases", "*", "*", "*.json"))
	if err != nil {
		return nil, err
	}
	out := Releases{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var env struct {
			Manifest struct {
				App       string            `json:"app"`
				Channel   string            `json:"channel"`
				Sequence  int64             `json:"sequence"`
				Documents map[string]string `json:"documents"`
				Files     map[string]string `json:"files"`
			} `json:"manifest"`
		}
		if err := json.Unmarshal(b, &env); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		m := env.Manifest
		paths := map[string]string{}
		for p, h := range m.Documents {
			paths[p] = h
		}
		if h, ok := m.Documents["/index.html"]; ok {
			paths["/"] = h
		}
		for p, h := range m.Files {
			paths[p] = h
		}
		out[releaseKey(m.App, m.Channel, m.Sequence)] = paths
	}
	return out, nil
}

// matches reports whether the payload names a published release, and every expected
// hash it carries is that release's hash for the path.
func (r Releases) matches(p *Payload) bool {
	paths, ok := r[releaseKey(p.App, p.Channel, p.Sequence)]
	if !ok {
		return false
	}
	for _, res := range p.Resources {
		if res.Expected != "" && paths[res.Path] != res.Expected {
			return false
		}
	}
	return true
}
