package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
)

// This path deliberately never starts the desktop interpreter. Keep both
// directory descriptors open while the operator compares the review to paper.
func runTerminal(action string, a, b volume, in io.Reader, out io.Writer, recheck func() error) error {
	var approval []string
	var summary string
	phrase := strings.ToUpper(action)
	switch action {
	case "create":
		summary = "Generate a new signing key and verify a copy on the second drive."
	case "backup":
		summary = "Copy the existing signing key to the second encrypted drive."
	case "export":
		summary = "Export only release.pub to the transfer drive."
	case "sign":
		review, err := operate("review", a, b, nil)
		if err != nil {
			return err
		}
		summary = releaseLine(review)
		phrase += " " + review.Prefix
		approval = []string{review.ID, review.Digest}
	default:
		return errors.New("unknown terminal operation")
	}
	if _, err := fmt.Fprintf(out, "From %q to %q\n%s\nType %q to confirm, or press Enter to cancel: ",
		a.file.Name(), b.file.Name(), summary, phrase); err != nil {
		return err
	}
	line, err := bufio.NewReader(io.LimitReader(in, 256)).ReadString('\n')
	if err != nil || line != phrase+"\n" {
		return errors.New("cancelled")
	}
	if err := recheck(); err != nil {
		return err
	}
	result, err := operate(action, a, b, approval)
	if err != nil {
		return err
	}
	switch action {
	case "sign":
		_, err = fmt.Fprintf(out, "Signed %s\nSaved %s.signed.json and %s.req\n", releaseLine(result), result.Prefix, result.Prefix)
	case "export":
		_, err = fmt.Fprintf(out, "Exported release.pub for %s\n", result.ID)
	default:
		_, err = fmt.Fprintf(out, "Verified both copies of %s\nSigsum key %s\nSigsum key hash %s\n",
			result.ID, result.Sigsum, result.Hash)
	}
	return err
}

func releaseLine(result *offlineResult) string {
	m := result.Manifest
	return fmt.Sprintf("%s %s %s sequence %s minimum %s created %s source %s commit %s manifest SHA-256 %s key %s",
		m.App, m.Version, m.Channel, m.Sequence, m.MinSequence, m.Created, m.Source.Repo, m.Source.Commit, result.Digest, result.ID)
}
