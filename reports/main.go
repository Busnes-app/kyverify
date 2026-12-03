// Command kyverify-reports is the opt-in mismatch report endpoint, reports.krotri.app
// (design §3, §10 item 8). It runs on its own host behind a TLS proxy, with none of the
// app servers' credentials. See docs/runbooks/report-endpoint.md.
//
//	keygen -out FILE                 make a report key; prints the public key for pins.ts
//	serve  -key FILE [-key FILE] -data DIR -feed DIR [-listen ADDR] [-ip-header NAME]
package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

type keyFile struct {
	Type       string `json:"type"`
	KeyID      string `json:"key_id"`
	PrivateKey string `json:"private_key"` // base64 X25519 scalar
}

const keyFileType = "kyverify-report-key/1"

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "kyverify-reports:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: kyverify-reports keygen|serve [flags]")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	switch args[0] {
	case "keygen":
		path := fs.String("out", "", "private key file to create (mode 0600, never overwritten)")
		id := fs.String("id", "", "key ID, e.g. report-2026-1 (primary) or report-2026-2 (backup)")
		if err := fs.Parse(args[1:]); err != nil || *path == "" || *id == "" {
			return errors.New("-out and -id are required")
		}
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		b, _ := json.MarshalIndent(keyFile{keyFileType, *id, base64.StdEncoding.EncodeToString(k.Bytes())}, "", "  ")
		f, err := os.OpenFile(*path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if _, err := f.Write(append(b, '\n')); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		fmt.Fprintf(out, "{ keyId: %q, publicKeyBase64: %q }\n", *id, base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()))
		return nil

	case "serve":
		var keyPaths listFlag
		fs.Var(&keyPaths, "key", "report private key file; repeat for the primary and the backup")
		data := fs.String("data", "", "directory for reports and counts")
		feed := fs.String("feed", "", "release feed checkout")
		listen := fs.String("listen", "127.0.0.1:8080", "address the TLS proxy forwards to")
		ipHeader := fs.String("ip-header", "", "header the TLS proxy puts the client IP in (empty: the connection's address)")
		perIP := fs.Int("per-ip-day", 20, "reports accepted per client IP hash per 24 hours")
		if err := fs.Parse(args[1:]); err != nil || len(keyPaths) == 0 || *data == "" || *feed == "" {
			return errors.New("-key, -data and -feed are required")
		}
		var keys []reportKey
		for _, p := range keyPaths {
			k, err := readKey(p)
			if err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
			keys = append(keys, k)
		}
		// The data directory must exist and be writable before any report is answered 202.
		if err := os.MkdirAll(*data, 0o700); err != nil {
			return err
		}
		probe, err := os.CreateTemp(*data, ".probe-*")
		if err != nil {
			return fmt.Errorf("-data is not writable: %w", err)
		}
		probe.Close()
		os.Remove(probe.Name())
		s := &Server{Keys: keys, Data: *data, Feed: *feed, PerIPDay: *perIP, IPHeader: *ipHeader,
			Now: time.Now, FeedReload: 10 * time.Minute}
		if _, err := loadReleases(*feed); err != nil {
			return err
		}
		if err := s.LoadSeen(); err != nil {
			return err
		}
		srv := &http.Server{Addr: *listen, Handler: s, ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 8 << 10,
			ErrorLog: log.New(io.Discard, "", 0)} // net/http logs can name client addresses
		go func() {
			t := time.NewTicker(time.Hour)
			defer t.Stop()
			for {
				if err := s.Maintain(); err != nil {
					fmt.Fprintln(os.Stderr, "kyverify-reports: maintenance:", err)
				}
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		}()
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			<-ctx.Done()
			shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(shut) // waits for in-flight reports
		}()
		if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		<-stopped
		return s.Flush()
	}
	return fmt.Errorf("unknown command %q", args[0])
}

func readKey(path string) (reportKey, error) {
	st, err := os.Stat(path)
	if err != nil {
		return reportKey{}, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return reportKey{}, errors.New("readable by other users; chmod 600 it")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return reportKey{}, err
	}
	var kf keyFile
	if err := decodeStrict(b, &kf); err != nil || kf.Type != keyFileType || kf.KeyID == "" {
		return reportKey{}, fmt.Errorf("not a %s file", keyFileType)
	}
	raw, err := base64.StdEncoding.DecodeString(kf.PrivateKey)
	if err != nil {
		return reportKey{}, err
	}
	return newReportKey(kf.KeyID, raw)
}
