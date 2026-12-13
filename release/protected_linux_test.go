//go:build goexperiment.runtimesecret && amd64

package main

import (
	"runtime/secret"
	"testing"
)

func TestProtectedTerminal(t *testing.T) {
	a, b := testVolume(t), testVolume(t)
	ran := false
	err := protectedTerminal(func() error {
		ran = secret.Enabled()
		_, err := operate("create", a, b, nil)
		return err
	})
	must(t, err)
	if !ran || secret.Enabled() {
		t.Fatal("expected only the private operation in secret mode")
	}
}
