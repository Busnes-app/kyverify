package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestTerminalCommands(t *testing.T) {
	for _, args := range [][]string{nil, {"review", "a", "b"}, {"sign", "a", "b", "id", "digest"}, {"create", "a", "b", "CREATE"}} {
		if validOperation("terminal", args) {
			t.Fatalf("unexpected command accepted %q", args)
		}
	}
	for _, action := range []string{"create", "backup", "export", "sign"} {
		if !validOperation("terminal", []string{action, "a", "b"}) {
			t.Fatalf("refused %s", action)
		}
	}
	if validOperation("gui", []string{"sign", "a", "b"}) || !validOperation("gui", []string{"sign", "a", "b", "id", "digest"}) {
		t.Fatal("GUI sign requires the reviewed ID and digest")
	}
}

func TestTerminalCeremony(t *testing.T) {
	a, b, transfer := testVolume(t), testVolume(t), testVolume(t)
	var out bytes.Buffer
	ok := func() error { return nil }
	for _, reply := range []string{"", "\n", "yes\n", "BACKUP\n", "CREATE"} {
		mustRefuse(t, runTerminal("create", a, b, strings.NewReader(reply), &out, ok))
	}
	if _, err := os.Stat(a.path() + "/release.key"); !os.IsNotExist(err) {
		t.Fatal("created a key before confirmation")
	}
	must(t, runTerminal("create", a, b, strings.NewReader("CREATE\n"), &out, ok))
	must(t, runTerminal("backup", a, testVolume(t), strings.NewReader("BACKUP\n"), &out, ok))
	must(t, runTerminal("export", b, transfer, strings.NewReader("EXPORT\n"), &out, ok))
	k, err := checkedKey(b.path())
	must(t, err)
	if strings.Count(out.String(), k.public().ID()) != 3 || !strings.Contains(out.String(), "Sigsum key hash") {
		t.Fatal("missing public identifiers")
	}
	m, e := k.priv.Seeds()
	for _, seed := range [][]byte{m, e} {
		if strings.Contains(out.String(), fmt.Sprintf("%x", seed)) {
			t.Fatal("private seed in terminal output")
		}
	}
}

func TestTerminalApproval(t *testing.T) {
	key, transfer := testVolume(t), testVolume(t)
	_, err := operate("create", key, testVolume(t), nil)
	must(t, err)
	writePair := func(seq int) {
		for _, name := range []string{"ci-manifest.json", "rebuilt-manifest.json"} {
			must(t, os.WriteFile(transfer.path()+"/"+name, testManifest(seq, 2), 0600))
		}
	}
	writePair(3)
	var out bytes.Buffer
	const phrase = "SIGN kydrive-web-stable-3\n"
	sign := func(reply string, check func() error) error {
		out.Reset()
		return runTerminal("sign", key, transfer, strings.NewReader(reply), &out, check)
	}
	ok := func() error { return nil }
	mustRefuse(t, sign("SIGN kydrive-web-stable-4\n", ok))
	mustRefuse(t, sign(phrase, func() error { return errors.New("network came up") }))
	mustRefuse(t, sign(phrase, func() error { writePair(4); return nil }))
	files, err := os.ReadDir(transfer.path())
	must(t, err)
	if len(files) != 2 {
		t.Fatal("unexpected output before successful confirmation")
	}
	writePair(3)
	review, err := operate("review", key, transfer, nil)
	must(t, err)
	must(t, sign(phrase, ok))
	for _, value := range []string{"kydrive-web 2026.12.3 stable sequence 3 minimum 2", review.ID,
		review.Digest, review.Manifest.Source.Commit, review.Manifest.Source.Repo, review.Manifest.Created} {
		if strings.Count(out.String(), value) != 2 {
			t.Fatalf("missing or inconsistent review and signed lines for %s", value)
		}
	}
	for _, ext := range []string{".req", ".signed.json"} {
		if _, err := os.Stat(transfer.path() + "/" + review.Prefix + ext); err != nil {
			t.Fatal(err)
		}
	}
}
