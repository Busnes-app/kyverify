//go:build !goexperiment.runtimesecret || !amd64

package main

import "errors"

func protectedTerminal(func() error) error {
	return errors.New("private operations require the Linux amd64 build from build-desktop.sh")
}
