package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"

	"sigsum.org/sigsum-go/pkg/crypto"
)

// The release feed (spec §1) is a directory, published as its own public repository:
//
//	releases/<app>/<channel>.json             the envelopes the extension accepts now
//	releases/<app>/<channel>/<sequence>.json  every envelope ever published (history)
//
// <channel>.json is a JSON array of every history envelope at or above the newest
// release's min_sequence, newest first. The extension reads it from RELEASE_FEED_BASE_URL.

// maxChannelBytes is the most the extension reads of a feed response
// (MAX_ENVELOPE_RESPONSE_BYTES in src/background/manifest-fetcher.ts). Over it, the
// extension drops the whole response, newest rollback floor included.
var maxChannelBytes = 512 * 1024 // a var only so a test can lower it

func historyDir(feed, app, channel string) string {
	return filepath.Join(feed, "releases", app, channel)
}

// readHistory returns the verified history envelopes for one app and channel, keyed
// by sequence.
func readHistory(feed, app, channel string, t Trust) (map[int64][]byte, error) {
	dir := historyDir(feed, app, channel)
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return map[int64][]byte{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[int64][]byte{}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		m, err := VerifyEnvelope(b, t)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		if e.Name() != strconv.FormatInt(m.seq(), 10)+".json" || m.App != app || m.Channel != channel {
			return nil, fmt.Errorf("%s: file name or directory does not match its manifest", e.Name())
		}
		out[m.seq()] = b
	}
	return out, nil
}

// Publish verifies an envelope and adds it to the feed. The sequence must be the next
// one for its app and channel, and min_sequence may never go down.
func Publish(feed string, envBytes []byte, t Trust) (*Manifest, error) {
	m, err := VerifyEnvelope(envBytes, t)
	if err != nil {
		return nil, err
	}
	// The channel file must hold at least this release (its rollback floor) within what
	// the extension reads; check that before anything is written.
	if alone, err := channelBytes([]json.RawMessage{envBytes}); err != nil {
		return nil, err
	} else if len(alone) > maxChannelBytes {
		return nil, fmt.Errorf("this envelope alone makes a %d-byte channel file; the extension reads %d", len(alone), maxChannelBytes)
	}
	hist, err := readHistory(feed, m.App, m.Channel, t)
	if err != nil {
		return nil, err
	}
	if prev, ok := hist[m.seq()]; ok {
		// A retry of a release whose history entry was written but whose channel file
		// was not: allowed only for the identical envelope.
		if !bytes.Equal(prev, envBytes) {
			return nil, fmt.Errorf("sequence %d is already published with a different envelope", m.seq())
		}
		return m, writeChannel(feed, m.App, m.Channel, hist)
	}
	if len(hist) > 0 {
		newest := slices.Max(slices.Collect(maps.Keys(hist)))
		if m.seq() != newest+1 {
			return nil, fmt.Errorf("sequence %d is not the next after %d", m.seq(), newest)
		}
		prev, _ := ParseManifest(envelopeManifest(hist[newest]))
		if m.minSeq() < prev.minSeq() {
			return nil, fmt.Errorf("min_sequence %d is lower than the previous release's %d", m.minSeq(), prev.minSeq())
		}
	}
	dir := historyDir(feed, m.App, m.Channel)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if err := writeNew(filepath.Join(dir, strconv.FormatInt(m.seq(), 10)+".json"), envBytes, 0o644); err != nil {
		return nil, err
	}
	hist[m.seq()] = envBytes
	return m, writeChannel(feed, m.App, m.Channel, hist)
}

// writeChannel rewrites <channel>.json atomically from the history: the releases at or
// above the newest min_sequence, newest first, as many as fit in maxChannelBytes. The
// newest, which carries the rollback floor, always fits; the full history stays in the
// sequence files.
func writeChannel(feed, app, channel string, hist map[int64][]byte) error {
	newest, err := ParseManifest(envelopeManifest(hist[slices.Max(slices.Collect(maps.Keys(hist)))]))
	if err != nil {
		return err
	}
	var current []json.RawMessage
	seqs := slices.Sorted(maps.Keys(hist))
	slices.Reverse(seqs)
	var out []byte
	for _, s := range seqs {
		if s < newest.minSeq() {
			break
		}
		next, err := channelBytes(append(current, json.RawMessage(hist[s])))
		if err != nil {
			return err
		}
		if len(next) > maxChannelBytes {
			if current == nil {
				return fmt.Errorf("the newest release alone is over %d bytes", maxChannelBytes)
			}
			break
		}
		current, out = append(current, json.RawMessage(hist[s])), next
	}
	dest := historyDir(feed, app, channel) + ".json"
	tmp := dest + ".tmp"
	if err := os.WriteFile(tmp, out, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, dest)
}

// channelBytes is the exact content of a channel file.
func channelBytes(envs []json.RawMessage) ([]byte, error) {
	b, err := json.MarshalIndent(envs, "", "  ")
	return append(b, '\n'), err
}

func envelopeManifest(b []byte) []byte {
	var env Envelope
	_ = json.Unmarshal(b, &env)
	return env.Manifest
}

// KnownChecksums returns the Sigsum leaf checksum of every published release in the
// feed. Every history file is verified first; a bad one is an error, not a skip.
func KnownChecksums(feed string, t Trust) (map[crypto.Hash]string, error) {
	out := map[crypto.Hash]string{}
	files, err := filepath.Glob(filepath.Join(feed, "releases", "*", "*", "*.json"))
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		m, err := VerifyEnvelope(b, t)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		out[leafChecksum(m.Canonical())] = fmt.Sprintf("%s/%s/%d", m.App, m.Channel, m.seq())
	}
	return out, nil
}
