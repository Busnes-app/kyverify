package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"sigsum.org/sigsum-go/pkg/client"
	"sigsum.org/sigsum-go/pkg/crypto"
	"sigsum.org/sigsum-go/pkg/merkle"
	"sigsum.org/sigsum-go/pkg/policy"
	"sigsum.org/sigsum-go/pkg/requests"
	"sigsum.org/sigsum-go/pkg/types"
)

// The log monitor (spec §1): every leaf a release key logged must be a release in the
// feed. A leaf with no matching release means the key signed something nobody published.

const monitorBatch = 512

// maxCosignatureAge bounds how old the witness cosignatures on a tree head may be. A log
// that stalls the monitor on an old, validly cosigned head could otherwise hide every
// later leaf; witnesses cosign far more often than this.
const maxCosignatureAge = 12 * time.Hour

// logState is where the last run stopped, per log key hash (hex).
type logState struct {
	Size     uint64 `json:"size"`
	RootHash string `json:"root_hash"`
}

// Alarm is one logged leaf by a release key that matches no published release.
type Alarm struct {
	Log      string
	Index    uint64
	Checksum string
}

// Monitor scans every log in the policy from the saved state to its current cosigned
// tree head. It returns alarms for unknown release-key leaves; an error means the log
// misbehaved or could not be read, which is an alarm of its own.
func Monitor(ctx context.Context, t Trust, known map[crypto.Hash]string, state map[string]logState, httpLog func(url string) client.Config, now time.Time) ([]Alarm, error) {
	var alarms []Alarm
	submit := t.submitKeys()
	logs, err := monitoredLogs(t.Policy)
	if err != nil {
		return nil, err
	}
	for _, l := range logs {
		keyHash := l.PublicKey.Hash()
		name := hex.EncodeToString(keyHash[:])
		cli := client.New(httpLog(l.URL))
		cth, err := cli.GetTreeHead(ctx)
		if err != nil {
			return nil, fmt.Errorf("log %s: %w", name, err)
		}
		if err := t.Policy.VerifyCosignedTreeHead(&keyHash, freshOnly(cth, now)); err != nil {
			return nil, fmt.Errorf("log %s: tree head without a fresh witness quorum (cosigned within %v): %w", name, maxCosignatureAge, err)
		}
		th := cth.TreeHead
		old := types.NewEmptyTreeHead()
		if s, ok := state[name]; ok {
			root, err := crypto.HashFromHex(s.RootHash)
			if err != nil {
				return nil, fmt.Errorf("state for %s: %w", name, err)
			}
			old = types.TreeHead{Size: s.Size, RootHash: root}
		}
		if err := checkConsistent(ctx, cli, &old, &th); err != nil {
			return nil, fmt.Errorf("log %s: %w", name, err)
		}
		for start := old.Size; start < th.Size; {
			end := min(start+monitorBatch, th.Size)
			leaves, err := cli.GetLeaves(ctx, requests.Leaves{StartIndex: start, EndIndex: end})
			if err != nil {
				return nil, fmt.Errorf("log %s: get-leaves %d:%d: %w", name, start, end, err)
			}
			if len(leaves) == 0 || uint64(len(leaves)) > end-start {
				return nil, fmt.Errorf("log %s: get-leaves %d:%d returned %d leaves", name, start, end, len(leaves))
			}
			if err := checkIncluded(ctx, cli, leaves, start, &th); err != nil {
				return nil, fmt.Errorf("log %s: %w", name, err)
			}
			for i, leaf := range leaves {
				if _, ours := submit[leaf.KeyHash]; !ours {
					continue
				}
				if err := leaf.Verify(submit); err != nil {
					return nil, fmt.Errorf("log %s: leaf %d has a bad signature", name, start+uint64(i))
				}
				if _, ok := known[leaf.Checksum]; !ok {
					alarms = append(alarms, Alarm{name, start + uint64(i), hex.EncodeToString(leaf.Checksum[:])})
				}
			}
			start += uint64(len(leaves))
		}
		state[name] = logState{th.Size, hex.EncodeToString(th.RootHash[:])}
	}
	return alarms, nil
}

// monitoredLogs returns every log in the policy, and refuses a policy with a log the
// monitor can't reach: the extension would accept releases logged there unwatched.
func monitoredLogs(p *policy.Policy) ([]policy.Entity, error) {
	var missing []string
	for _, l := range p.GetLogs() {
		if l.URL == "" {
			h := l.PublicKey.Hash()
			missing = append(missing, hex.EncodeToString(h[:]))
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("the policy has logs with no URL, which the monitor can't scan: %v", missing)
	}
	logs := p.GetLogsWithUrl()
	if len(logs) == 0 {
		return nil, errors.New("the policy names no log to monitor")
	}
	return logs, nil
}

// freshOnly keeps the cosignatures made within maxCosignatureAge of now (and not more
// than 10 minutes ahead of it), so the quorum check counts only those.
func freshOnly(cth types.CosignedTreeHead, now time.Time) *types.CosignedTreeHead {
	fresh := cth
	fresh.Cosignatures = map[crypto.Hash]types.Cosignature{}
	oldest, newest := now.Add(-maxCosignatureAge).Unix(), now.Add(10*time.Minute).Unix()
	for k, cs := range cth.Cosignatures {
		if ts := int64(cs.Timestamp); ts >= oldest && ts <= newest {
			fresh.Cosignatures[k] = cs
		}
	}
	return &fresh
}

func checkConsistent(ctx context.Context, cli *client.Client, old, cur *types.TreeHead) error {
	switch {
	case cur.Size < old.Size:
		return fmt.Errorf("log shrank from %d to %d", old.Size, cur.Size)
	case cur.Size == old.Size:
		if cur.RootHash != old.RootHash {
			return errors.New("same size, different root hash: split view")
		}
		return nil
	case old.Size == 0:
		return nil
	}
	p, err := cli.GetConsistencyProof(ctx, requests.ConsistencyProof{OldSize: old.Size, NewSize: cur.Size})
	if err != nil {
		return fmt.Errorf("get-consistency-proof: %w", err)
	}
	if err := p.Verify(old, cur); err != nil {
		return fmt.Errorf("consistency proof: %w", err)
	}
	return nil
}

// checkIncluded proves leaves[start:] are exactly the log's leaves at those indices in
// th, so a log cannot hide a leaf by serving a different list.
func checkIncluded(ctx context.Context, cli *client.Client, leaves []types.Leaf, start uint64, th *types.TreeHead) error {
	hashes := make([]crypto.Hash, len(leaves))
	for i := range leaves {
		hashes[i] = leaves[i].ToHash()
	}
	end := start + uint64(len(leaves))
	if th.Size == 1 {
		if hashes[0] != th.RootHash {
			return errors.New("the only leaf does not match the root hash")
		}
		return nil
	}
	proofAt := func(i uint64, h crypto.Hash) (types.InclusionProof, error) {
		p, err := cli.GetInclusionProof(ctx, requests.InclusionProof{Size: th.Size, LeafHash: h})
		if err == nil && p.LeafIndex != i {
			err = fmt.Errorf("inclusion proof for index %d names index %d", i, p.LeafIndex)
		}
		return p, err
	}
	first, err := proofAt(start, hashes[0])
	if err != nil {
		return err
	}
	if len(hashes) == 1 {
		return first.Verify(&hashes[0], th)
	}
	if end == th.Size {
		return merkle.VerifyInclusionTail(hashes, start, &th.RootHash, first.Path)
	}
	last, err := proofAt(end-1, hashes[len(hashes)-1])
	if err != nil {
		return err
	}
	return merkle.VerifyInclusionBatch(hashes, start, th.Size, &th.RootHash, first.Path, last.Path)
}

func readState(path string) (map[string]logState, error) {
	state := map[string]logState{}
	if path == "" {
		return state, nil
	}
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return state, nil
	}
	if err != nil {
		return nil, err
	}
	return state, json.Unmarshal(b, &state)
}

func writeState(path string, state map[string]logState) error {
	if path == "" {
		return nil
	}
	b, _ := json.MarshalIndent(state, "", "  ")
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

func printAlarms(w io.Writer, alarms []Alarm) {
	for _, a := range alarms {
		fmt.Fprintf(w, "ALARM: log %s leaf %d (checksum %s) was logged by a release key but matches no published release\n", a.Log, a.Index, a.Checksum)
	}
}
