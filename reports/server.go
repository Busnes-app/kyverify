package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Server is the report endpoint (design §3, §10 item 8). What it keeps:
//
//   - no access log and no IP address. The rate limiter keys each client by an HMAC of
//     its IP under a random key held only in memory and replaced every 24 hours, so a
//     hash can't be tied back to an IP once its key is gone;
//   - the day's count of distinct senders per release and path, computed from those
//     hashes and written when the key rotates, never the hashes themselves;
//   - reports, one JSON line each in reports-YYYY-MM-DD.jsonl (the day it arrived; no
//     time of day), for 90 days. Then only counts per app, release and kind remain
//     (aggregate.json).
//
// Every well-formed report gets the same 202 and an empty body, whether it was stored,
// dropped as unknown, a duplicate or over a limit, so the endpoint is no oracle (§9).
type Server struct {
	Keys       []reportKey
	Data       string // directory for reports, sender counts and the aggregate
	Feed       string // release feed checkout
	PerIPDay   int    // reports accepted per client IP hash per key period
	IPHeader   string // header carrying the client IP from the TLS proxy, or "" for RemoteAddr
	Now        func() time.Time
	FeedReload time.Duration // how often to reread the feed

	mu         sync.Mutex
	releases   Releases
	releasesAt time.Time
	ipKey      []byte
	ipKeyAt    time.Time
	perIP      map[string]int
	senders    map[string]map[string]bool // release/path -> distinct IP hashes
	seenIDs    map[string]time.Time       // report IDs seen in the last 24 hours, to drop retries
	retainedAt time.Time
}

const (
	keyPeriod = 24 * time.Hour
	retention = 90 * 24 * time.Hour
)

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/v1/report" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		// No CORS answer, so a web page can't make a preflighted request either.
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "", http.StatusMethodNotAllowed)
		return
	}
	// A web page can POST text/plain cross-site without a preflight and spend a
	// visitor's quota. Krotri Verify sends application/json from its own background
	// context, so require that, and refuse any web origin.
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		http.Error(w, "", http.StatusUnsupportedMediaType)
		return
	}
	if o := r.Header.Get("Origin"); strings.HasPrefix(o, "http://") || strings.HasPrefix(o, "https://") || o == "null" {
		http.Error(w, "", http.StatusForbidden)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSealedBody))
	if err != nil {
		http.Error(w, "", http.StatusRequestEntityTooLarge)
		return
	}
	p, err := openReport(body, s.Keys)
	if err != nil {
		http.Error(w, "", http.StatusBadRequest)
		return
	}
	if err := s.accept(p, s.clientIP(r)); err != nil {
		// A storage failure is the operator's problem, not the sender's; say nothing.
		fmt.Fprintln(os.Stderr, "kyverify-reports: storing a report failed:", err)
	}
	w.WriteHeader(http.StatusAccepted)
}

func (s *Server) clientIP(r *http.Request) string {
	if s.IPHeader != "" {
		return strings.TrimSpace(r.Header.Get(s.IPHeader))
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// accept applies the release check, the per-IP-hash limit and deduplication, then
// stores the report.
func (s *Server) accept(p *Payload, ip string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now()
	if err := s.rotate(now); err != nil {
		return err
	}
	if err := s.reloadReleases(now); err != nil {
		return err
	}
	if seen, ok := s.seenIDs[p.ReportID]; !s.releases.matches(p) || (ok && now.Sub(seen) < keyPeriod) {
		return nil
	}
	mac := hmac.New(sha256.New, s.ipKey)
	mac.Write([]byte(ip))
	ipHash := string(mac.Sum(nil))
	if s.perIP[ipHash] >= s.PerIPDay {
		return nil
	}
	// Count the report only once it is stored, so a failed write can be retried.
	if err := s.appendReport(now, p); err != nil {
		return err
	}
	s.perIP[ipHash]++
	s.seenIDs[p.ReportID] = now
	for _, res := range p.Resources {
		k := releaseKey(p.App, p.Channel, p.Sequence) + " " + res.Path
		if s.senders[k] == nil {
			s.senders[k] = map[string]bool{}
		}
		s.senders[k][ipHash] = true
	}
	return nil
}

// Maintain runs hourly: it replaces an IP key older than 24 hours even when no report
// arrives (so no hash outlives its day, and the day's counts get written), then applies
// retention.
func (s *Server) Maintain() error {
	s.mu.Lock()
	err := s.rotate(s.Now())
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return s.Retain()
}

// rotate replaces the IP key every 24 hours. Before the old key goes, the distinct
// sender counts it produced are written out and the hashes dropped.
func (s *Server) rotate(now time.Time) error {
	if s.ipKey != nil && now.Sub(s.ipKeyAt) < keyPeriod {
		return nil
	}
	if s.ipKey != nil {
		if err := s.writeSenderCounts(); err != nil {
			return err
		}
	}
	s.ipKey = make([]byte, 32)
	if _, err := rand.Read(s.ipKey); err != nil {
		return err
	}
	s.ipKeyAt, s.perIP, s.senders = now, map[string]int{}, map[string]map[string]bool{}
	// Report IDs expire on their own clock, not the IP key's: a retry just after a
	// rotation is still a retry.
	if s.seenIDs == nil {
		s.seenIDs = map[string]time.Time{}
	}
	for id, at := range s.seenIDs {
		if now.Sub(at) >= keyPeriod {
			delete(s.seenIDs, id)
		}
	}
	return nil
}

func (s *Server) reloadReleases(now time.Time) error {
	if s.releases != nil && now.Sub(s.releasesAt) < s.FeedReload {
		return nil
	}
	r, err := loadReleases(s.Feed)
	if err != nil {
		return err
	}
	s.releases, s.releasesAt = r, now
	return nil
}

func day(t time.Time) string { return t.UTC().Format("2006-01-02") }

func (s *Server) appendReport(now time.Time, p *Payload) error {
	line, err := json.Marshal(struct {
		Day string `json:"received_day"`
		*Payload
	}{day(now), p})
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(s.Data, "reports-"+day(now)+".jsonl"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Truncate(st.Size()) // no torn line for the next append to join
		f.Close()
		return err
	}
	return f.Close()
}

func (s *Server) writeSenderCounts() error {
	if len(s.senders) == 0 {
		return nil
	}
	counts := map[string]int{}
	for k, set := range s.senders {
		counts[k] = len(set)
	}
	b, _ := json.MarshalIndent(counts, "", "  ")
	name := filepath.Join(s.Data, fmt.Sprintf("senders-%s-%d.json", day(s.ipKeyAt), s.ipKeyAt.Unix()))
	return os.WriteFile(name, append(b, '\n'), 0o600)
}

// LoadSeen restores deduplication after a restart: report IDs stored today or yesterday
// count as seen from now for 24 hours. (Stored reports keep the day only, so this is at
// least, never less than, the 24-hour window.)
func (s *Server) LoadSeen() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now()
	if err := s.rotate(now); err != nil {
		return err
	}
	for _, d := range []string{day(now), day(now.Add(-keyPeriod))} {
		b, err := os.ReadFile(filepath.Join(s.Data, "reports-"+d+".jsonl"))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		for line := range strings.Lines(string(b)) {
			var p struct {
				ReportID string `json:"report_id"`
			}
			if json.Unmarshal([]byte(line), &p) == nil && p.ReportID != "" {
				s.seenIDs[p.ReportID] = now
			}
		}
	}
	return nil
}

// Flush writes the current sender counts; call it on shutdown.
func (s *Server) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writeSenderCounts()
}

// aggregate is what remains of reports after 90 days. Folded names the files already
// counted but not yet deleted, so an interrupted run never counts a file twice.
type aggregate struct {
	Counts map[string]int  `json:"counts"` // "app/channel/sequence kind" -> reports
	Folded map[string]bool `json:"folded,omitempty"`
}

// Retain folds report and sender-count files older than 90 days into aggregate.json and
// deletes them, one file at a time: count it and record that, then delete it.
func (s *Server) Retain() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	aggPath := filepath.Join(s.Data, "aggregate.json")
	agg := aggregate{Counts: map[string]int{}, Folded: map[string]bool{}}
	if b, err := os.ReadFile(aggPath); err == nil {
		if err := json.Unmarshal(b, &agg); err != nil {
			return fmt.Errorf("aggregate.json: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if agg.Counts == nil {
		agg.Counts = map[string]int{}
	}
	if agg.Folded == nil {
		agg.Folded = map[string]bool{}
	}
	save := func() error {
		b, _ := json.MarshalIndent(agg, "", "  ")
		tmp := aggPath + ".tmp"
		if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
			return err
		}
		return os.Rename(tmp, aggPath)
	}
	old, err := s.filesBefore(day(s.Now().Add(-retention)))
	if err != nil {
		return err
	}
	for _, f := range old {
		name := filepath.Base(f)
		if !agg.Folded[name] && strings.HasPrefix(name, "reports-") {
			b, err := os.ReadFile(f)
			if err != nil {
				return err
			}
			for line := range strings.Lines(string(b)) {
				var p Payload
				if json.Unmarshal([]byte(line), &p) == nil {
					agg.Counts[releaseKey(p.App, p.Channel, p.Sequence)+" "+p.Kind]++
				}
			}
			agg.Folded[name] = true
			if err := save(); err != nil {
				return err
			}
		}
		if err := os.Remove(f); err != nil {
			return err
		}
		delete(agg.Folded, name)
		if err := save(); err != nil {
			return err
		}
	}
	return nil
}

// filesBefore lists report and sender-count files whose day is before cutoff.
func (s *Server) filesBefore(cutoff string) ([]string, error) {
	var out []string
	for _, pattern := range []string{"reports-*.jsonl", "senders-*.json"} {
		files, err := filepath.Glob(filepath.Join(s.Data, pattern))
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			name := strings.TrimPrefix(strings.TrimPrefix(filepath.Base(f), "reports-"), "senders-")
			if len(name) >= 10 && name[:10] < cutoff {
				out = append(out, f)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}
