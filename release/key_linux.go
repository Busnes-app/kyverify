package main

import (
	"encoding/hex"
	"errors"
	"os"

	"github.com/Busnes-app/ky-primitives/hybridsig"
	"golang.org/x/sys/unix"
)

const keyFileType = "kyverify-release-key/1"

// Isolate file I/O on a dedicated page. Locking is best effort because an
// unprivileged live user may have a zero memlock limit. All swap must be off.
type keyPage []byte

func newKeyPage() (keyPage, error) {
	page, err := unix.Mmap(-1, 0, os.Getpagesize(), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
	if err != nil {
		return nil, err
	}
	_ = unix.Mlock(page)
	return page, nil
}

func (p keyPage) destroy() {
	clear(p)
	_ = unix.Munmap(p) // also releases any page lock
}

func generateKey(dir string) error {
	priv, err := hybridsig.Generate()
	if err != nil {
		return err
	}
	k := releaseKey{priv}
	defer k.destroy()
	return storeKey(dir, k)
}

// Encode directly into the page. Do not put seed strings in the Go heap or
// let a pooled JSON encoder retain the serialized key.
func storeKey(dir string, k releaseKey) error {
	page, err := newKeyPage()
	if err != nil {
		return err
	}
	defer page.destroy()
	m, e := k.priv.Seeds()
	defer clear(m)
	defer clear(e)
	b := append(page[:0], "{\n  \"type\": \""+keyFileType+"\",\n  \"mldsa65_seed\": \""...)
	b = hex.AppendEncode(b, m)
	b = append(b, "\",\n  \"ed25519_seed\": \""...)
	b = hex.AppendEncode(b, e)
	b = append(b, "\"\n}\n"...)
	if err := writeNew(dir+"/release.key", b, 0600); err != nil {
		return err
	}
	if err := writeNew(dir+"/release.pub", publicBytes(k), 0644); err != nil {
		os.Remove(dir + "/release.key")
		return err
	}
	return nil
}

type seedField struct {
	data    [hybridsig.SeedBytes]byte
	present bool
}

func (f *seedField) UnmarshalJSON(b []byte) error {
	if f.present || len(b) != 2*len(f.data)+2 || b[0] != '"' || b[len(b)-1] != '"' {
		return errors.New("invalid seed field")
	}
	_, err := hex.Decode(f.data[:], b[1:len(b)-1])
	f.present = err == nil
	return err
}

func decodeKey(b []byte) (releaseKey, error) {
	var file struct {
		Type string    `json:"type"`
		ML   seedField `json:"mldsa65_seed"`
		Ed   seedField `json:"ed25519_seed"`
	}
	defer clear(file.ML.data[:])
	defer clear(file.Ed.data[:])
	if err := decodeStrict(b, &file); err != nil || file.Type != keyFileType || !file.ML.present || !file.Ed.present {
		return releaseKey{}, errors.New("invalid release key")
	}
	priv, err := hybridsig.FromSeeds(file.ML.data[:], file.Ed.data[:])
	if err != nil {
		return releaseKey{}, err
	}
	return releaseKey{priv}, nil
}
