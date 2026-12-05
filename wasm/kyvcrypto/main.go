//go:build js && wasm

// Command kyvcrypto is KyVerify's own wasm glue: the age mlkem768x25519 hybrid recipient
// (KyDrive) and Argon2id for the unlock passphrase. Load it with Go's wasm_exec.js; it sets
// globalThis.kyvcrypto. Bytes are Uint8Array. A failed call returns {error} instead of throwing.
package main

import (
	"bytes"
	"errors"
	"io"
	"syscall/js"

	"filippo.io/age"
	"golang.org/x/crypto/argon2"
)

var (
	u8Ctor  = js.Global().Get("Uint8Array")
	errArgs = errors.New("kyvcrypto: wrong number or type of arguments")
)

// maxAgeBytes caps one age message, so a caller can't exhaust the worker's memory.
const maxAgeBytes = 64 << 20

func bytesArg(v js.Value) ([]byte, error) {
	if !v.InstanceOf(u8Ctor) {
		return nil, errArgs
	}
	b := make([]byte, v.Length())
	js.CopyBytesToGo(b, v)
	return b, nil
}

func intArg(v js.Value, lo, hi int) (int, error) {
	if v.Type() != js.TypeNumber || v.Float() != float64(v.Int()) || v.Int() < lo || v.Int() > hi {
		return 0, errArgs
	}
	return v.Int(), nil
}

func toJS(b []byte) js.Value {
	v := u8Ctor.New(len(b))
	js.CopyBytesToJS(v, b)
	return v
}

func ageGenerate(args []js.Value) (any, error) {
	if len(args) != 0 {
		return nil, errArgs
	}
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		return nil, err
	}
	secret := []byte(id.String())
	defer clear(secret)
	return map[string]any{"identity": toJS(secret), "recipient": id.Recipient().String()}, nil
}

// ageEncrypt(recipient string, plaintext) accepts only hybrid recipients, as KyDrive does.
func ageEncrypt(args []js.Value) (any, error) {
	if len(args) != 2 || args[0].Type() != js.TypeString {
		return nil, errArgs
	}
	r, err := age.ParseHybridRecipient(args[0].String())
	if err != nil {
		return nil, err
	}
	msg, err := bytesArg(args[1])
	if err != nil {
		return nil, err
	}
	defer clear(msg)
	if len(msg) > maxAgeBytes {
		return nil, errors.New("kyvcrypto: message too large")
	}
	var out bytes.Buffer
	w, err := age.Encrypt(&out, r)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(msg); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return toJS(out.Bytes()), nil
}

// ageDecrypt(identity, ciphertext) -> plaintext.
func ageDecrypt(args []js.Value) (any, error) {
	if len(args) != 2 {
		return nil, errArgs
	}
	secret, err := bytesArg(args[0])
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	ct, err := bytesArg(args[1])
	if err != nil {
		return nil, err
	}
	id, err := age.ParseHybridIdentity(string(secret))
	if err != nil {
		return nil, errors.New("kyvcrypto: not an age hybrid identity")
	}
	r, err := age.Decrypt(bytes.NewReader(ct), id)
	if err != nil {
		return nil, err
	}
	msg, err := io.ReadAll(io.LimitReader(r, maxAgeBytes+1))
	if err != nil {
		return nil, err
	}
	if len(msg) > maxAgeBytes {
		clear(msg)
		return nil, errors.New("kyvcrypto: message too large")
	}
	defer clear(msg)
	return toJS(msg), nil
}

// argon2id(passphrase, salt, time, memoryKiB, threads) -> 32-byte key. Bounds stop a caller
// from asking for a cost the worker can't pay; the key store sets the real floor.
func argon2id(args []js.Value) (any, error) {
	if len(args) != 5 {
		return nil, errArgs
	}
	pass, err := bytesArg(args[0])
	if err != nil {
		return nil, err
	}
	defer clear(pass)
	salt, err := bytesArg(args[1])
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return nil, errArgs
	}
	t, err := intArg(args[2], 1, 16)
	if err != nil {
		return nil, err
	}
	m, err := intArg(args[3], 8, 1<<18)
	if err != nil {
		return nil, err
	}
	p, err := intArg(args[4], 1, 4)
	if err != nil {
		return nil, err
	}
	key := argon2.IDKey(pass, salt, uint32(t), uint32(m), uint8(p), 32)
	defer clear(key)
	return toJS(key), nil
}

func main() {
	fns := map[string]func([]js.Value) (any, error){
		"ageGenerate": ageGenerate, "ageEncrypt": ageEncrypt, "ageDecrypt": ageDecrypt, "argon2id": argon2id,
	}
	obj := js.Global().Get("Object").New()
	for name, f := range fns {
		obj.Set(name, js.FuncOf(func(_ js.Value, args []js.Value) (result any) {
			defer func() {
				if r := recover(); r != nil {
					result = map[string]any{"error": "kyvcrypto: internal error"}
				}
			}()
			v, err := f(args)
			if err != nil {
				return map[string]any{"error": err.Error()}
			}
			return v
		}))
	}
	done := make(chan struct{})
	obj.Set("exit", js.FuncOf(func(js.Value, []js.Value) any {
		select {
		case <-done:
		default:
			close(done)
		}
		return nil
	}))
	js.Global().Set("kyvcrypto", obj)
	<-done
}
