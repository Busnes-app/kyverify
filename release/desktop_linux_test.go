package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/ky-primitives/hybridsig"
	"sigsum.org/sigsum-go/pkg/requests"
)

// Simulated removable drives and all key material live in test temp directories.
func testVolume(t *testing.T) volume {
	t.Helper()
	dir := t.TempDir()
	f, err := os.Open(dir)
	must(t, err)
	t.Cleanup(func() { f.Close() })
	return volume{f, dir}
}

func mustRefuse(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("unexpected success")
	}
}

func TestDesktopDrives(t *testing.T) {
	a, b := testVolume(t), testVolume(t)
	_, err := operate("create", a, a, nil)
	mustRefuse(t, err)
	_, err = openVolume(a.disk, true)
	mustRefuse(t, err)
	_, err = openVolume(b.disk, false)
	mustRefuse(t, err)
	root := t.TempDir()
	disk := root + "/usb1/1-1/block/sda"
	part := disk + "/sda1"
	dm := root + "/dm-0"
	must(t, os.MkdirAll(part, 0700))
	must(t, os.WriteFile(part+"/partition", []byte("1"), 0600))
	must(t, os.MkdirAll(dm+"/dm", 0700))
	must(t, os.MkdirAll(dm+"/slaves", 0700))
	must(t, os.Symlink(part, dm+"/slaves/sda1"))
	_, err = usbDisk(part, true)
	mustRefuse(t, err)
	must(t, os.WriteFile(dm+"/dm/uuid", []byte("CRYPT-LUKS1-test"), 0600))
	_, err = usbDisk(dm, true)
	mustRefuse(t, err)
	must(t, os.WriteFile(dm+"/dm/uuid", []byte("CRYPT-LUKS2-test"), 0600))
	got, err := usbDisk(dm, true)
	must(t, err)
	plain, err := usbDisk(part, false)
	must(t, err)
	if got != disk || plain != disk {
		t.Fatal("failed to identify the same physical disk")
	}
	must(t, os.Symlink(part, dm+"/slaves/sda2"))
	_, err = usbDisk(dm, true)
	mustRefuse(t, err)
}

func TestDesktopOffline(t *testing.T) {
	const swap = "Filename Type Size Used Priority\n"
	must(t, checkHost([]net.Interface{{Flags: net.FlagUp | net.FlagLoopback}}, swap))
	mustRefuse(t, checkHost(nil, swap+"/dev/zram0 partition 1 1 0\n"))
	mustRefuse(t, checkHost(nil, ""))
	mustRefuse(t, checkHost([]net.Interface{{Flags: net.FlagUp}}, swap))
	mustRefuse(t, checkHost(nil, swap+"/swapfile file 1 1 0\n"))
}

func TestDesktopCeremony(t *testing.T) {
	a, b, transfer := testVolume(t), testVolume(t), testVolume(t)
	result, err := operate("create", a, b, nil)
	must(t, err)
	for _, v := range []volume{a, b} {
		k, err := checkedKey(v.path())
		must(t, err)
		if result.ID != k.public().ID() {
			t.Fatal("wrong key ID")
		}
	}
	copyA, err := os.ReadFile(a.path() + "/release.key")
	must(t, err)
	copyB, err := os.ReadFile(b.path() + "/release.key")
	must(t, err)
	if !bytes.Equal(copyA, copyB) {
		t.Fatal("backup differs")
	}
	_, err = operate("create", a, testVolume(t), nil)
	mustRefuse(t, err)
	_, err = operate("create", testVolume(t), b, nil)
	mustRefuse(t, err)
	_, err = operate("backup", a, b, nil)
	mustRefuse(t, err)
	_, err = operate("backup", a, testVolume(t), nil)
	must(t, err)
	export, err := operate("export", b, transfer, nil)
	must(t, err)
	names, err := os.ReadDir(transfer.path())
	must(t, err)
	if len(names) != 1 || names[0].Name() != "release.pub" {
		t.Fatal("unexpected transfer files")
	}
	keys, err := readPublicKeys([]string{transfer.path() + "/release.pub"})
	must(t, err)
	if keys[0].ID() != export.ID || export.ID != result.ID {
		t.Fatal("wrong public export")
	}
	_, err = operate("export", a, transfer, nil)
	mustRefuse(t, err)
	for _, info := range []*offlineResult{result, export} {
		wire, err := json.Marshal(info)
		must(t, err)
		var priv struct {
			MLDSA65Seed string `json:"mldsa65_seed"`
			Ed25519Seed string `json:"ed25519_seed"`
		}
		must(t, json.Unmarshal(copyA, &priv))
		if bytes.Contains(wire, []byte(priv.MLDSA65Seed)) || bytes.Contains(wire, []byte(priv.Ed25519Seed)) {
			t.Fatal("private data reached the interface")
		}
	}
	must(t, os.Chmod(a.path()+"/release.key", 0644))
	_, err = checkedKey(a.path())
	mustRefuse(t, err)
	must(t, os.Remove(a.path()+"/release.key"))
	must(t, os.Symlink(b.path()+"/release.key", a.path()+"/release.key"))
	_, err = checkedKey(a.path())
	mustRefuse(t, err)
}

func TestDesktopReviewAndSign(t *testing.T) {
	key, other, transfer := testVolume(t), testVolume(t), testVolume(t)
	_, err := operate("create", key, testVolume(t), nil)
	must(t, err)
	_, err = operate("create", other, testVolume(t), nil)
	must(t, err)
	ci := transfer.path() + "/ci-manifest.json"
	rebuild := transfer.path() + "/rebuilt-manifest.json"
	must(t, os.WriteFile(ci, testManifest(3, 1), 0600))
	must(t, os.Link(ci, rebuild))
	_, err = operate("review", key, transfer, nil)
	mustRefuse(t, err)
	must(t, os.Remove(rebuild))
	must(t, os.Symlink(ci, rebuild))
	_, err = operate("review", key, transfer, nil)
	mustRefuse(t, err)
	must(t, os.Remove(rebuild))
	must(t, os.WriteFile(rebuild, testManifest(3, 2), 0600))
	_, err = operate("review", key, transfer, nil)
	mustRefuse(t, err)
	must(t, os.WriteFile(ci, testManifest(3, 2), 0600))
	private := key.path() + "/release.key"
	must(t, os.Rename(private, private+".away"))
	review, err := operate("review", key, transfer, nil)
	must(t, err)
	_, err = operate("sign", key, transfer, review)
	mustRefuse(t, err)
	must(t, os.Rename(private+".away", private))
	_, err = operate("sign", key, transfer, nil)
	mustRefuse(t, err)
	_, err = operate("sign", other, transfer, review)
	mustRefuse(t, err)
	for _, file := range []string{ci, rebuild} {
		must(t, os.WriteFile(file, testManifest(4, 2), 0600))
		_, err = operate("sign", key, transfer, review)
		mustRefuse(t, err)
	}
	for _, file := range []string{ci, rebuild} {
		must(t, os.WriteFile(file, testManifest(3, 2), 0600))
	}
	prefix := filepath.Join(transfer.path(), "kydrive-web-stable-3")
	must(t, os.WriteFile(prefix+".req", []byte("keep"), 0600))
	_, err = operate("sign", key, transfer, review)
	mustRefuse(t, err)
	if _, err := os.Stat(prefix + ".signed.json"); !os.IsNotExist(err) {
		t.Fatal("partial output")
	}
	must(t, os.Remove(prefix+".req"))
	_, err = operate("sign", key, transfer, review)
	must(t, err)
	_, err = operate("sign", key, transfer, review)
	mustRefuse(t, err)
	raw, err := os.ReadFile(prefix + ".signed.json")
	must(t, err)
	var env Envelope
	must(t, decodeStrict(raw, &env))
	k, err := checkedKey(key.path())
	must(t, err)
	m, err := ParseManifest(env.Manifest)
	must(t, err)
	must(t, verifySignatures(m.Canonical(), env.Signatures, Trust{Keys: []*hybridsig.PublicKey{k.public()}, Threshold: 1}))
	var req requests.Leaf
	data, err := os.ReadFile(prefix + ".req")
	must(t, err)
	must(t, req.FromASCII(bytes.NewReader(data)))
	_, err = req.Verify()
	must(t, err)
	if req.Message != leafMessage(m) || req.PublicKey != edPublic(k.public()) || !strings.Contains(string(raw), review.ID) {
		t.Fatal("request and envelope do not match")
	}
}

func TestKeygenNeverOverwrites(t *testing.T) {
	dir := t.TempDir()
	if err := generateKey(dir); err != nil {
		t.Fatal(err)
	}
	first, _ := os.ReadFile(filepath.Join(dir, "release.key"))
	if st, _ := os.Stat(filepath.Join(dir, "release.key")); st.Mode().Perm() != 0o600 {
		t.Fatalf("release.key mode %v, want 0600", st.Mode().Perm())
	}
	if err := generateKey(dir); err == nil {
		t.Fatal("keygen overwrote an existing key")
	}
	if again, _ := os.ReadFile(filepath.Join(dir, "release.key")); !bytes.Equal(first, again) {
		t.Fatal("release.key changed")
	}
	k, err := checkedKey(dir)
	must(t, err)
	pubs, err := readPublicKeys([]string{filepath.Join(dir, "release.pub")})
	must(t, err)
	if pubs[0].ID() != k.public().ID() {
		t.Fatal("release.pub does not match release.key")
	}
}

// keygen never leaves a private key behind without its public key.
func TestKeygenLeavesNoHalfPair(t *testing.T) {
	dir := t.TempDir()
	must(t, os.WriteFile(filepath.Join(dir, "release.pub"), []byte("old\n"), 0o644))
	if err := generateKey(dir); err == nil {
		t.Fatal("keygen succeeded over an existing release.pub")
	}
	if _, err := os.Stat(filepath.Join(dir, "release.key")); err == nil {
		t.Fatal("keygen left a release.key without its release.pub")
	}
}

func TestGUIOnlyReviewsPublicInputs(t *testing.T) {
	key, transfer := testVolume(t), testVolume(t)
	must(t, generateKey(key.path()))
	for _, name := range []string{"ci-manifest.json", "rebuilt-manifest.json"} {
		must(t, os.WriteFile(transfer.path()+"/"+name, testManifest(3, 2), 0600))
	}
	review, err := operate("review", key, transfer, nil)
	must(t, err)
	var out bytes.Buffer
	must(t, dispatch(context.Background(), "gui", []string{"review", transfer.path()}, &out))
	var public offlineResult
	must(t, json.Unmarshal(out.Bytes(), &public))
	if public.ID != "" || public.Digest != review.Digest || public.Manifest == nil {
		t.Fatal("unexpected public review")
	}
	for _, args := range [][]string{
		{"gui", "sign", key.path(), transfer.path(), review.ID, review.Digest},
		{"gui", "create", key.path(), transfer.path()},
		{"gui", "backup", key.path(), transfer.path()},
		{"gui", "export", key.path(), transfer.path()},
		{"terminal", "sign", key.path(), transfer.path(), review.ID, review.Digest},
		{"sign", "-key", key.path() + "/release.key", "-manifest", transfer.path() + "/ci-manifest.json",
			"-rebuilt", transfer.path() + "/rebuilt-manifest.json", "-out", transfer.path() + "/test"},
		{"keygen", "-out", transfer.path()},
	} {
		err := dispatch(context.Background(), args[0], args[1:], &out)
		mustRefuse(t, err)
		if args[0] == "gui" && !strings.Contains(err.Error(), "public manifest review only") {
			t.Fatal("GUI request reached the private operation path")
		}
	}
	files, err := os.ReadDir(transfer.path())
	must(t, err)
	if len(files) != 2 {
		t.Fatal("unapproved request wrote output")
	}
	pty, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	must(t, err)
	defer pty.Close()
	mustRefuse(t, checkConsole(pty))
}

func TestRejectGroupReadableKey(t *testing.T) {
	dir := t.TempDir()
	must(t, generateKey(dir))
	must(t, os.Chmod(dir+"/release.key", 0640))
	_, err := checkedKey(dir)
	mustRefuse(t, err)
}

func TestPrivateKeyLifecycle(t *testing.T) {
	dir := t.TempDir()
	must(t, generateKey(dir))
	k, err := checkedKey(dir)
	must(t, err)
	priv := k.priv
	k.destroy()
	if k.priv != nil {
		t.Fatal("retained private key")
	}
	_, err = priv.Sign(releaseDomain, []byte("test"))
	mustRefuse(t, err)
	b, err := os.ReadFile(dir + "/release.key")
	must(t, err)
	defer clear(b)
	for _, invalid := range [][]byte{b[:len(b)/2], bytes.Replace(b, []byte("ed25519_seed"), []byte("mldsa65_seed"), 1),
		bytes.Replace(b, []byte("mldsa65_seed\": \""), []byte("mldsa65_seed\": \"xx"), 1)} {
		_, err := decodeKey(invalid)
		mustRefuse(t, err)
	}
	must(t, os.WriteFile(dir+"/release.key", make([]byte, os.Getpagesize()), 0600))
	_, err = checkedKey(dir)
	mustRefuse(t, err)
}
