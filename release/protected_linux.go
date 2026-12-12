//go:build goexperiment.runtimesecret && amd64

package main

import (
	"runtime"
	"runtime/secret"
)

// Include allocations internal to hybridsig, crypto/mldsa and Sigsum.
// Only an error may survive the operation. Force collection after unwinding
// so unreachable secret heap allocations are eligible for erasure.
func protectedTerminal(run func() error) (err error) {
	defer runtime.GC()
	secret.Do(func() { err = run() })
	return err
}
