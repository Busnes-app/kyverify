package main

import (
	"bytes"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Busnes-app/ky-primitives/hybridsig"
	"golang.org/x/sys/unix"
	"sigsum.org/sigsum-go/pkg/crypto"
)

//go:embed desktop.py
var desktopSource string

// build-desktop.sh supplies the vendored product name.
var desktopTitle = "Offline release signer"

func init() { desktop = runDesktop }

// Only the short-lived Go process opens the private file. The Qt process
// receives review data, public identifiers and output names.
func runDesktop(mode string, args []string, out io.Writer) error {
	if mode == "gui" && len(args) == 0 {
		// Reuse this running executable even if the original path changes.
		exe := fmt.Sprintf("/proc/%d/exe", os.Getpid())
		cmd := exec.Command("/usr/bin/python3", "-I", "-c", desktopSource, exe, desktopTitle)
		cmd.Stderr = os.Stderr
		return cmd.Run()
	}
	if !validOperation(mode, args) {
		return errors.New("use gui or terminal create|backup|export|sign KEY_DIR SECOND_DIR")
	}
	if err := offlineHost(); err != nil {
		return err
	}
	keys := args[0] == "create" || args[0] == "backup"
	a, err := openVolume(args[1], true)
	if err != nil {
		return fmt.Errorf("signing drive: %w", err)
	}
	defer a.file.Close()
	b, err := openVolume(args[2], keys)
	if err != nil {
		return fmt.Errorf("second drive: %w", err)
	}
	defer b.file.Close()
	if mode == "terminal" {
		tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
		if err != nil {
			return errors.New("terminal approval requires a controlling terminal")
		}
		defer tty.Close()
		return runTerminal(args[0], a, b, tty, tty, offlineHost)
	}
	result, err := operate(args[0], a, b, args[3:])
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}

func validOperation(mode string, args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "create", "backup", "export":
		return len(args) == 3
	case "review":
		return mode == "gui" && len(args) == 3
	case "sign":
		return mode == "gui" && len(args) == 5 || mode == "terminal" && len(args) == 3
	}
	return false
}

func offlineHost() error {
	if os.Geteuid() == 0 {
		return errors.New("run the signer as an ordinary user")
	}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		return err
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return err
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	swap, err := os.ReadFile("/proc/swaps")
	if err != nil {
		return err
	}
	return checkHost(interfaces, string(swap))
}

func checkHost(interfaces []net.Interface, swap string) error {
	for _, i := range interfaces {
		if i.Flags&net.FlagUp != 0 && i.Flags&net.FlagLoopback == 0 {
			return errors.New("disable all network interfaces except loopback on the offline machine")
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(swap), "\n")[1:] {
		if !regexp.MustCompile(`^/dev/zram[0-9]+\s`).MatchString(line) {
			return errors.New("disable disk swap on the offline machine")
		}
	}
	return nil
}

type volume struct {
	file *os.File
	disk string
}

// Hold the selected filesystem open through every operation. A subsequent
// unmount must never redirect a key write to the underlying host directory.
func (v volume) path() string { return fmt.Sprintf("/proc/self/fd/%d", v.file.Fd()) }

func openVolume(path string, key bool) (volume, error) {
	fd, err := unix.Open(path, unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return volume{}, errors.New("choose a mounted USB folder")
	}
	f := os.NewFile(uintptr(fd), path)
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(fd, &st) != nil || unix.Fstatfs(fd, &fs) != nil || (key && fs.Type != unix.EXT4_SUPER_MAGIC) {
		f.Close()
		return volume{}, errors.New("use ext4 on a LUKS2 USB drive for signing keys")
	}
	dev := fmt.Sprintf("/sys/dev/block/%d:%d", unix.Major(st.Dev), unix.Minor(st.Dev))
	disk, err := usbDisk(dev, key)
	if err != nil {
		f.Close()
		return volume{}, err
	}
	return volume{f, disk}, nil
}

func usbDisk(dev string, key bool) (string, error) {
	if key {
		uuid, err := os.ReadFile(dev + "/dm/uuid")
		if err != nil || !strings.HasPrefix(string(uuid), "CRYPT-LUKS2-") {
			return "", errors.New("unlock a LUKS2 volume before selecting its folder")
		}
		slaves, err := os.ReadDir(dev + "/slaves")
		if err != nil || len(slaves) != 1 {
			return "", errors.New("use a single USB disk under LUKS2")
		}
		dev += "/slaves/" + slaves[0].Name()
	}
	disk, err := filepath.EvalSymlinks(dev)
	if err != nil || !regexp.MustCompile(`/usb[0-9]+/`).MatchString(disk) {
		return "", errors.New("use a direct USB disk, with a plain USB drive for transfer")
	}
	if _, err := os.Stat(disk + "/partition"); err == nil {
		disk = filepath.Dir(disk)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return disk, nil
}

func desktopFile(path string, private bool) ([]byte, os.FileInfo, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || (private && st.Mode().Perm() != 0600) {
		return nil, nil, errors.New("expected a regular file, with mode 0600 for the private key")
	}
	const limit = 2 << 20
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(b) > limit {
		return nil, nil, errors.New("file unreadable or larger than 2 MiB")
	}
	return b, st, nil
}

func checkedKey(dir string) (releaseKey, error) {
	b, _, err := desktopFile(dir+"/release.key", true)
	if err != nil {
		return releaseKey{}, errors.New("cannot read release.key as a private 0600 file")
	}
	defer clear(b)
	k, err := decodeKey(b)
	if err != nil {
		return releaseKey{}, errors.New("invalid release key")
	}
	pub, _, err := desktopFile(dir+"/release.pub", false)
	if err != nil || !bytes.Equal(pub, publicBytes(k)) {
		return releaseKey{}, errors.New("release.pub is missing or does not match the signing key")
	}
	return k, nil
}

func desktopManifest(dir string) (*Manifest, error) {
	ci, a, err := desktopFile(dir+"/ci-manifest.json", false)
	if err != nil {
		return nil, errors.New("cannot read ci-manifest.json")
	}
	other, b, err := desktopFile(dir+"/rebuilt-manifest.json", false)
	if err != nil || os.SameFile(a, b) {
		return nil, errors.New("provide a separate rebuilt-manifest.json")
	}
	m, err := ParseManifest(ci)
	if err != nil {
		return nil, errors.New("CI manifest is invalid. Use check for diagnostics")
	}
	rebuilt, err := ParseManifest(other)
	if err != nil || !bytes.Equal(m.Canonical(), rebuilt.Canonical()) {
		return nil, errors.New("the independent rebuild is invalid or differs from CI")
	}
	return m, nil
}

// Only public fields cross the UI boundary.
type offlineResult struct {
	ID       string    `json:"id"`
	Sigsum   string    `json:"sigsum,omitempty"`
	Hash     string    `json:"hash,omitempty"`
	Digest   string    `json:"digest,omitempty"`
	Manifest *Manifest `json:"manifest,omitempty"`
	Prefix   string    `json:"prefix,omitempty"`
}

func operate(action string, first, second volume, approval []string) (*offlineResult, error) {
	if first.disk == second.disk {
		return nil, errors.New("choose two physically separate USB drives")
	}
	a, b := first.path(), second.path()
	if action == "review" || action == "sign" {
		return releaseOperation(action, a, b, approval)
	}
	if action == "create" || action == "backup" {
		for _, name := range []string{"release.pub", "release.key"} {
			if _, err := os.Lstat(b + "/" + name); !errors.Is(err, os.ErrNotExist) {
				return nil, errors.New("use an empty backup folder. Existing keys are never replaced")
			}
		}
		if action == "create" {
			if _, err := generateKey(a); err != nil {
				return nil, errors.New("cannot create the key. Check permissions and existing files on KEY-A")
			}
		}
	}
	k, err := checkedKey(a)
	if err != nil {
		return nil, err
	}
	id := k.public().ID()
	info := &offlineResult{ID: id}
	switch action {
	case "create", "backup":
		if err := storeKey(b, k); err != nil {
			return nil, errors.New("KEY-A holds the key. Keep it safe and retry Backup with an empty KEY-B folder")
		}
		copyKey, err := checkedKey(b)
		if err != nil || copyKey.public().ID() != id {
			return nil, errors.New("backup verification failed. Preserve KEY-A and inspect KEY-B")
		}
		ed := edPublic(k.public())
		info.Sigsum = hex.EncodeToString(ed[:])
		info.Hash = fmt.Sprintf("%x", crypto.HashBytes(ed[:]))
	case "export":
		if err := writeNew(b+"/release.pub", publicBytes(k), 0644); err != nil {
			return nil, errors.New("cannot write release.pub. Choose a writable folder without that file")
		}
	default:
		return nil, errors.New("unknown desktop operation")
	}
	return info, nil
}

func releaseOperation(action, a, b string, approval []string) (*offlineResult, error) {
	m, err := desktopManifest(b)
	if err != nil {
		return nil, err
	}
	data, _, err := desktopFile(a+"/release.pub", false)
	if err != nil {
		return nil, errors.New("cannot read the public key on the signing drive")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, errors.New("invalid public key")
	}
	pub, err := hybridsig.ParsePublicKey(raw)
	if err != nil {
		return nil, errors.New("invalid public key")
	}
	digest := fmt.Sprintf("%x", leafMessage(m))
	prefix := fmt.Sprintf("%s-%s-%s", m.App, m.Channel, m.Sequence)
	if action == "sign" {
		if len(approval) != 2 || approval[0] != pub.ID() || approval[1] != digest {
			return nil, errors.New("key or release changed. Review again")
		}
		k, err := checkedKey(a)
		if err != nil || k.public().ID() != pub.ID() {
			return nil, errors.New("cannot confirm the reviewed key. Check release.key, mode 0600 and release.pub")
		}
		if err := writeSignature(k, m, b+"/"+prefix); err != nil {
			return nil, errors.New("cannot save both outputs. Check free space, permissions and existing release files")
		}
	}
	return &offlineResult{ID: pub.ID(), Digest: digest, Manifest: m, Prefix: prefix}, nil
}
