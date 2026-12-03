package main

// The keys and feed in testdata/ are TEST-ONLY. testdata/sealed-report.json was sealed
// by the extension's own code (src/core/hpke.ts, src/core/report.ts) with
// scripts/gen-report-vector.mjs.

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func testKey(t *testing.T) (reportKey, *ecdh.PublicKey) {
	t.Helper()
	b, err := os.ReadFile("testdata/test-report-key.json")
	must(t, err)
	p := filepath.Join(t.TempDir(), "k.json")
	must(t, os.WriteFile(p, b, 0o600)) // git doesn't keep the 0600 mode
	k, err := readKey(p)
	must(t, err)
	var kf keyFile
	must(t, json.Unmarshal(b, &kf))
	raw, _ := base64.StdEncoding.DecodeString(kf.PrivateKey)
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	must(t, err)
	return k, priv.PublicKey()
}

// seal seals a payload the way the extension does.
func seal(t *testing.T, pub *ecdh.PublicKey, keyID string, payload any) []byte {
	t.Helper()
	pk, err := hpke.NewDHKEMPublicKey(pub)
	must(t, err)
	enc, s, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(hpkeInfo))
	must(t, err)
	plain, err := json.Marshal(payload)
	must(t, err)
	ct, err := s.Seal([]byte(hpkeInfo+":"+keyID), plain)
	must(t, err)
	b, _ := json.Marshal(sealedReport{1, suite, keyID, base64.StdEncoding.EncodeToString(enc), base64.StdEncoding.EncodeToString(ct)})
	return b
}

func goodPayload(t *testing.T) map[string]any {
	t.Helper()
	b, err := os.ReadFile("testdata/payload.json")
	must(t, err)
	var m map[string]any
	must(t, json.Unmarshal(b, &m))
	return m
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newServer(t *testing.T) (*Server, *clock) {
	t.Helper()
	k, _ := testKey(t)
	c := &clock{time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)}
	return &Server{Keys: []reportKey{k}, Data: t.TempDir(), Feed: "testdata/feed", PerIPDay: 2,
		IPHeader: "X-Client-IP", Now: c.now, FeedReload: time.Minute}, c
}

func post(s *Server, ip string, body []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/v1/report", bytes.NewReader(body))
	r.Header.Set("X-Client-IP", ip)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func stored(t *testing.T, s *Server) []string {
	t.Helper()
	var lines []string
	files, _ := filepath.Glob(filepath.Join(s.Data, "reports-*.jsonl"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		must(t, err)
		lines = append(lines, strings.Split(strings.TrimSpace(string(b)), "\n")...)
	}
	return lines
}

func TestOpensAReportSealedByTheExtension(t *testing.T) {
	k, _ := testKey(t)
	body, err := os.ReadFile("testdata/sealed-report.json")
	must(t, err)
	p, err := openReport(body, []reportKey{k})
	must(t, err)
	if p.ReportID == "" || p.Resources[0].Path != "/assets/index-3f9a.js" || p.Browser.Version != "161" {
		t.Fatalf("unexpected payload %+v", p)
	}
}

func TestStoresOnlyReportsForPublishedReleases(t *testing.T) {
	s, _ := newServer(t)
	body, err := os.ReadFile("testdata/sealed-report.json")
	must(t, err)
	if w := post(s, "192.0.2.1", body); w.Code != http.StatusAccepted || w.Body.Len() != 0 {
		t.Fatalf("good report: %d %q", w.Code, w.Body.String())
	}
	if w := post(s, "192.0.2.1", body); w.Code != http.StatusAccepted {
		t.Fatalf("retry: %d", w.Code)
	}
	if n := len(stored(t, s)); n != 1 {
		t.Fatalf("stored %d reports, want 1 (a retry of the same report_id is dropped)", n)
	}

	_, pub := testKey(t)
	unknown := goodPayload(t)
	unknown["sequence"] = 41
	unknown["report_id"] = "AAAAAAAAAAAAAAAAAAAAAA"
	wrongHash := goodPayload(t)
	wrongHash["report_id"] = "BBBBBBBBBBBBBBBBBBBBBB"
	wrongHash["resources"] = []map[string]string{{"path": "/assets/index-3f9a.js", "expected": "sha384-" + strings.Repeat("D", 64)}}
	for name, p := range map[string]any{"unknown release": unknown, "hash the release doesn't list": wrongHash} {
		if w := post(s, "192.0.2.2", seal(t, pub, "test-report-1", p)); w.Code != http.StatusAccepted || w.Body.Len() != 0 {
			t.Fatalf("%s: the answer must be the same 202, got %d", name, w.Code)
		}
	}
	if n := len(stored(t, s)); n != 1 {
		t.Fatalf("stored %d reports, want 1: reports naming no published release are dropped", n)
	}
	for _, line := range stored(t, s) {
		if strings.Contains(line, "192.0.2") {
			t.Fatal("a stored report contains the client IP")
		}
	}
}

func TestRateLimitPerIPHashAndKeyRotation(t *testing.T) {
	s, c := newServer(t)
	_, pub := testKey(t)
	send := func(ip string, i int) {
		p := goodPayload(t)
		p["report_id"] = strings.Repeat(string(rune('a'+i)), 22)
		if w := post(s, ip, seal(t, pub, "test-report-1", p)); w.Code != http.StatusAccepted {
			t.Fatalf("report %d: %d", i, w.Code)
		}
	}
	for i := range 3 {
		send("198.51.100.7", i)
	}
	send("198.51.100.8", 3)
	if n := len(stored(t, s)); n != 3 {
		t.Fatalf("stored %d, want 3 (2 from the limited IP, 1 from another)", n)
	}

	// After 24 hours the IP key is replaced: the limit resets, and the day's distinct
	// sender counts are written without the hashes.
	c.t = c.t.Add(25 * time.Hour)
	send("198.51.100.7", 4)
	if n := len(stored(t, s)); n != 4 {
		t.Fatalf("after rotation stored %d, want 4", n)
	}
	files, _ := filepath.Glob(filepath.Join(s.Data, "senders-*.json"))
	if len(files) != 1 {
		t.Fatalf("want one sender-count file, got %v", files)
	}
	b, _ := os.ReadFile(files[0])
	var counts map[string]int
	must(t, json.Unmarshal(b, &counts))
	if counts["kydrive-web/stable/42 /assets/index-3f9a.js"] != 2 {
		t.Fatalf("distinct senders: %v, want 2", counts)
	}
}

func TestRefusesMalformedReports(t *testing.T) {
	s, _ := newServer(t)
	k, pub := testKey(t)
	body, _ := os.ReadFile("testdata/sealed-report.json")
	var sealed sealedReport
	must(t, json.Unmarshal(body, &sealed))
	retagged := sealed
	retagged.KeyID = "test-report-2"
	otherKey := reportKey{"test-report-2", k.priv}
	s.Keys = append(s.Keys, otherKey)
	retaggedBody, _ := json.Marshal(retagged)

	extra := goodPayload(t)
	extra["user"] = "someone"
	query := goodPayload(t)
	query["resources"] = []map[string]string{{"path": "/a.js?token=1"}}
	fullVersion := goodPayload(t)
	fullVersion["browser"] = map[string]string{"name": "firefox", "version": "161.0.1"}

	cases := map[string][]byte{
		"not JSON":                     []byte("{"),
		"unknown key":                  seal(t, pub, "nope", goodPayload(t)),
		"key_id changed after sealing": retaggedBody,
		"extra payload field":          seal(t, pub, "test-report-1", extra),
		"path with a query":            seal(t, pub, "test-report-1", query),
		"full browser version":         seal(t, pub, "test-report-1", fullVersion),
		"over 8 KiB":                   bytes.Repeat([]byte("a"), maxSealedBody+1),
	}
	for name, b := range cases {
		if w := post(s, "192.0.2.9", b); w.Code == http.StatusAccepted {
			t.Errorf("%s: accepted", name)
		}
	}
	if w := httptest.NewRecorder(); true {
		s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/report", nil))
		if w.Code != http.StatusMethodNotAllowed {
			t.Errorf("GET: %d", w.Code)
		}
	}
	if n := len(stored(t, s)); n != 0 {
		t.Fatalf("stored %d malformed reports", n)
	}
}

func TestRetentionKeepsOnlyAggregatesAfter90Days(t *testing.T) {
	s, c := newServer(t)
	body, _ := os.ReadFile("testdata/sealed-report.json")
	post(s, "192.0.2.1", body)
	c.t = c.t.Add(25 * time.Hour)
	must(t, s.Flush())
	c.t = c.t.Add(91 * 24 * time.Hour)
	must(t, s.Retain())
	left, _ := filepath.Glob(filepath.Join(s.Data, "*"))
	if len(left) != 1 || filepath.Base(left[0]) != "aggregate.json" {
		t.Fatalf("after 90 days want only aggregate.json, have %v", left)
	}
	b, _ := os.ReadFile(left[0])
	if !strings.Contains(string(b), `"kydrive-web/stable/42 hash-mismatch": 1`) {
		t.Fatalf("aggregate: %s", b)
	}
}

// A retention run interrupted after counting a file but before deleting it must not
// count that file again.
func TestRetentionIsIdempotent(t *testing.T) {
	s, c := newServer(t)
	body, _ := os.ReadFile("testdata/sealed-report.json")
	post(s, "192.0.2.1", body)
	c.t = c.t.Add(92 * 24 * time.Hour)
	files, _ := filepath.Glob(filepath.Join(s.Data, "reports-*.jsonl"))
	must(t, os.WriteFile(filepath.Join(s.Data, "aggregate.json"),
		fmt.Appendf(nil, `{"counts":{"kydrive-web/stable/42 hash-mismatch":1},"folded":{%q:true}}`, filepath.Base(files[0])), 0o600))
	must(t, s.Retain())
	b, _ := os.ReadFile(filepath.Join(s.Data, "aggregate.json"))
	var agg aggregate
	must(t, json.Unmarshal(b, &agg))
	if agg.Counts["kydrive-web/stable/42 hash-mismatch"] != 1 || len(agg.Folded) != 0 {
		t.Fatalf("after an interrupted run: %s", b)
	}
	if left, _ := filepath.Glob(filepath.Join(s.Data, "reports-*")); len(left) != 0 {
		t.Fatalf("not deleted: %v", left)
	}
}

// A web page can send text/plain cross-site without a preflight. It must be refused
// before it spends the visitor's quota.
func TestRefusesWebPageSubmissions(t *testing.T) {
	s, _ := newServer(t)
	s.PerIPDay = 1
	body, _ := os.ReadFile("testdata/sealed-report.json")
	for name, hdr := range map[string][2]string{
		"text/plain":     {"text/plain", ""},
		"no type":        {"", ""},
		"web origin":     {"application/json", "https://evil.example"},
		"sandboxed page": {"application/json", "null"},
	} {
		r := httptest.NewRequest(http.MethodPost, "/v1/report", bytes.NewReader(body))
		r.Header.Set("X-Client-IP", "203.0.113.5")
		if hdr[0] != "" {
			r.Header.Set("Content-Type", hdr[0])
		}
		if hdr[1] != "" {
			r.Header.Set("Origin", hdr[1])
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code == http.StatusAccepted {
			t.Errorf("%s: accepted", name)
		}
	}
	// The extension's own request (an extension origin) still gets in: the quota is unspent.
	r := httptest.NewRequest(http.MethodPost, "/v1/report", bytes.NewReader(body))
	r.Header.Set("X-Client-IP", "203.0.113.5")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "moz-extension://0f1e2d3c")
	s.ServeHTTP(httptest.NewRecorder(), r)
	if n := len(stored(t, s)); n != 1 {
		t.Fatalf("the extension's report after refused web submissions: stored %d, want 1", n)
	}
}

func TestKeyFileRules(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "k.json")
	var out bytes.Buffer
	must(t, run(t.Context(), []string{"keygen", "-out", p, "-id", "report-test"}, &out))
	if !strings.Contains(out.String(), "publicKeyBase64") {
		t.Fatalf("keygen output: %s", out.String())
	}
	if err := run(t.Context(), []string{"keygen", "-out", p, "-id", "report-test"}, &out); err == nil {
		t.Fatal("keygen overwrote a key")
	}
	if _, err := readKey(p); err != nil {
		t.Fatal(err)
	}
	must(t, os.Chmod(p, 0o640))
	if _, err := readKey(p); err == nil {
		t.Fatal("a group-readable key was accepted")
	}
}

// With no further traffic, hourly maintenance still replaces the day's IP key and writes
// its sender counts: no hash outlives 24 hours.
func TestMaintenanceRotatesWithoutTraffic(t *testing.T) {
	s, c := newServer(t)
	body, _ := os.ReadFile("testdata/sealed-report.json")
	post(s, "192.0.2.1", body)
	firstKey := string(s.ipKey)
	c.t = c.t.Add(25 * time.Hour)
	must(t, s.Maintain())
	if string(s.ipKey) == firstKey || len(s.perIP) != 0 {
		t.Fatal("maintenance did not replace an expired IP key")
	}
	if files, _ := filepath.Glob(filepath.Join(s.Data, "senders-*.json")); len(files) != 1 {
		t.Fatalf("sender counts not written: %v", files)
	}
}

// A report whose write fails is not counted, so the same report can be stored later.
func TestFailedWriteIsNotCounted(t *testing.T) {
	s, _ := newServer(t)
	body, _ := os.ReadFile("testdata/sealed-report.json")
	good := s.Data
	s.Data = filepath.Join(good, "missing")
	post(s, "192.0.2.1", body)
	s.Data = good
	post(s, "192.0.2.1", body)
	if n := len(stored(t, s)); n != 1 {
		t.Fatalf("after a failed write, the retry stored %d reports, want 1", n)
	}
}

// A retry just after the IP key rotates is still a retry of the same report.
func TestDedupSurvivesKeyRotation(t *testing.T) {
	s, c := newServer(t)
	_, pub := testKey(t)
	first := goodPayload(t)
	first["report_id"] = strings.Repeat("F", 22)
	post(s, "192.0.2.9", seal(t, pub, "test-report-1", first)) // starts the IP key's day
	c.t = c.t.Add(23 * time.Hour)
	body, _ := os.ReadFile("testdata/sealed-report.json")
	post(s, "192.0.2.1", body)
	c.t = c.t.Add(2 * time.Hour) // the IP key rotates; the report is 2 hours old
	must(t, s.Maintain())
	post(s, "192.0.2.1", body)
	if n := len(stored(t, s)); n != 2 {
		t.Fatalf("a retry across a key rotation was stored again: %d reports, want 2", n)
	}
	c.t = c.t.Add(23 * time.Hour)
	post(s, "192.0.2.1", body)
	if n := len(stored(t, s)); n != 3 {
		t.Fatalf("after 24 hours the same report_id is new again: %d reports, want 3", n)
	}
}

func TestRefusesAMissingFeed(t *testing.T) {
	if _, err := loadReleases(filepath.Join(t.TempDir(), "typo")); err == nil {
		t.Fatal("a missing feed directory was accepted")
	}
}

// A restart must not forget which reports were already stored.
func TestDedupSurvivesRestart(t *testing.T) {
	s, c := newServer(t)
	body, _ := os.ReadFile("testdata/sealed-report.json")
	post(s, "192.0.2.1", body)
	restarted := &Server{Keys: s.Keys, Data: s.Data, Feed: s.Feed, PerIPDay: s.PerIPDay,
		IPHeader: s.IPHeader, Now: c.now, FeedReload: s.FeedReload}
	c.t = c.t.Add(time.Hour)
	must(t, restarted.LoadSeen())
	post(restarted, "192.0.2.1", body)
	if n := len(stored(t, restarted)); n != 1 {
		t.Fatalf("a retry after a restart was stored again: %d reports", n)
	}
}
