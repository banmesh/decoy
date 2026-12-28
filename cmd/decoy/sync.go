// "decoy sync" collects hostnames from Traefik and writes them to a plain JSON
// list. It runs apart from the honeypot, which only ever sees that list.
package main

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// namesFromAcme decodes only the domain fields; certificates and keys are skipped.
func namesFromAcme(file string) ([]string, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var resolvers map[string]struct {
		Certificates []struct {
			Domain struct {
				Main string
				SANs []string
			}
		}
	}
	if err := json.Unmarshal(raw, &resolvers); err != nil {
		return nil, fmt.Errorf("%s: not a valid acme.json", file)
	}
	var out []string
	for _, r := range resolvers {
		for _, c := range r.Certificates {
			out = append(out, c.Domain.Main)
			out = append(out, c.Domain.SANs...)
		}
	}
	return out, nil
}

// namesFromCerts walks a folder and reads the DNS names of every unexpired
// server certificate in it (Caddy, Nginx Proxy Manager, certbot, ...).
func namesFromCerts(dir string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(dir+string(filepath.Separator), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		// Follows symlinks, as used in letsencrypt's live/ folder.
		if i, err := os.Stat(p); err != nil || !i.Mode().IsRegular() || i.Size() > 1<<20 {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for {
			var block *pem.Block
			if block, raw = pem.Decode(raw); block == nil {
				return nil
			}
			if block.Type != "CERTIFICATE" { // private keys are ignored
				continue
			}
			c, err := x509.ParseCertificate(block.Bytes)
			if err == nil && !c.IsCA && time.Now().Before(c.NotAfter) {
				out = append(out, c.DNSNames...)
			}
		}
	})
	return out, err
}

var (
	hostCall = regexp.MustCompile(`(!\s*)?\bHost\(([^)]*)\)`)
	quoted   = regexp.MustCompile("[`\"]([^`\"]+)[`\"]")
)

// namesFromTraefik reads Host() rules from the API. If service is set, only
// routers pointing at that service count.
func namesFromTraefik(base, service string) ([]string, error) {
	client := &http.Client{Timeout: 15 * time.Second}
	var out []string
	for page := 1; ; page++ {
		res, err := client.Get(fmt.Sprintf("%s/api/http/routers?per_page=100&page=%d", strings.TrimRight(base, "/"), page))
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
		closeErr := res.Body.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close Traefik API response: %w", closeErr)
		}
		if res.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("traefik API: %s", res.Status)
		}
		var routers []struct{ Rule, Service string }
		if err := json.Unmarshal(body, &routers); err != nil {
			return nil, fmt.Errorf("traefik API: %w", err)
		}
		for _, r := range routers {
			name, _, _ := strings.Cut(r.Service, "@")
			if service != "" && name != service {
				continue
			}
			for _, call := range hostCall.FindAllStringSubmatch(r.Rule, -1) {
				if call[1] != "" { // negated: !Host(...)
					continue
				}
				for _, q := range quoted.FindAllStringSubmatch(call[2], -1) {
					out = append(out, q[1])
				}
			}
		}
		// Traefik sets X-Next-Page to 1 on the last page.
		if next := res.Header.Get("X-Next-Page"); next == "" || next == "1" {
			return out, nil
		}
	}
}

func syncOnce(acme, traefik, service, out string, certDirs []string) error {
	var names []string
	for _, dir := range certDirs {
		n, err := namesFromCerts(dir)
		if err != nil {
			return err
		}
		log.Printf("%s: %d certificate names", dir, len(n))
		names = append(names, n...)
	}
	if acme != "" {
		n, err := namesFromAcme(acme)
		if err != nil {
			return err
		}
		names = append(names, n...)
	}
	if traefik != "" {
		n, err := namesFromTraefik(traefik, service)
		if err != nil {
			return err
		}
		names = append(names, n...)
	}
	clean := []string{}
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		if n != "" && !strings.HasPrefix(n, "*.") { // wildcards name no host
			clean = append(clean, n)
		}
	}
	slices.Sort(clean)
	clean = slices.Compact(clean)
	b, _ := json.MarshalIndent(clean, "", "  ")
	if old, err := os.ReadFile(out); err == nil && string(old) == string(b) {
		return nil
	}
	if err := os.WriteFile(out+".tmp", b, 0o644); err != nil {
		return err
	}
	if err := os.Rename(out+".tmp", out); err != nil {
		return err
	}
	log.Printf("wrote %d names to %s", len(clean), out)
	return nil
}

func runSync(args []string) {
	f := flag.NewFlagSet("sync", flag.ExitOnError)
	acme := f.String("acme", "", "path to Traefik's acme.json")
	traefik := f.String("traefik", "", "Traefik API base URL, e.g. http://traefik:8080")
	service := f.String("service", "", "with -traefik: only routers using this service")
	out := f.String("out", "/names/names.json", "output file")
	every := f.Duration("every", 0, "repeat interval, 0 = run once")
	var certDirs []string
	f.Func("certs", "folder with PEM certificates, repeatable", func(v string) error {
		certDirs = append(certDirs, v)
		return nil
	})
	if err := f.Parse(args); err != nil {
		log.Fatalf("sync flags: %v", err)
	}
	if *acme == "" && *traefik == "" && len(certDirs) == 0 {
		log.Fatal("sync needs -acme, -traefik or -certs")
	}
	if err := syncOnce(*acme, *traefik, *service, *out, certDirs); err != nil {
		log.Fatalf("initial sync failed: %v", err)
	}
	if *every <= 0 {
		return
	}
	for {
		time.Sleep(*every)
		if err := syncOnce(*acme, *traefik, *service, *out, certDirs); err != nil {
			log.Printf("sync failed, keeping old list: %v", err)
		}
	}
}
