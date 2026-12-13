//go:build !goexperiment.runtimesecret || !amd64

package main

import "testing"

func TestUnprotectedBuildRefusesPrivateOperations(t *testing.T) {
	mustRefuse(t, protectedTerminal(func() error {
		t.Fatal("entered private operation without runtime protection")
		return nil
	}))
}
