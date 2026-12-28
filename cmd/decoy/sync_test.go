package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSyncInvalidSourceStopsAtStartup(t *testing.T) {
	if os.Getenv("DECOY_SYNC_TEST_HELPER") == "1" {
		args := []string{"-acme", os.Getenv("DECOY_SYNC_TEST_ACME")}
		if traefik := os.Getenv("DECOY_SYNC_TEST_TRAEFIK"); traefik != "" {
			args = []string{"-traefik", traefik}
		}
		runSync(append(args, "-every", "1h"))
		return
	}

	tests := []struct {
		name     string
		acme     string
		traefik  string
		contains string
	}{
		{
			name:     "missing ACME file",
			acme:     filepath.Join(t.TempDir(), "missing-acme.json"),
			contains: "initial sync failed:",
		},
		{
			name:     "unreachable Traefik API",
			traefik:  "http://127.0.0.1:1",
			contains: "initial sync failed:",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestSyncInvalidSourceStopsAtStartup$")
			env := []string{"DECOY_SYNC_TEST_HELPER=1", "DECOY_SYNC_TEST_ACME=" + tt.acme}
			if tt.traefik != "" {
				env = append(env, "DECOY_SYNC_TEST_TRAEFIK="+tt.traefik)
			}
			cmd.Env = append(os.Environ(), env...)
			var output bytes.Buffer
			cmd.Stdout = &output
			cmd.Stderr = &output
			if err := cmd.Start(); err != nil {
				t.Fatalf("start sync helper: %v", err)
			}

			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("sync unexpectedly succeeded with an invalid source")
				}
				if !strings.Contains(output.String(), tt.contains) {
					t.Fatalf("sync did not log an initial failure: %s", output.String())
				}
			case <-time.After(3 * time.Second):
				_ = cmd.Process.Kill()
				if err := <-done; err == nil {
					t.Error("sync helper exited without an error after being killed")
				}
				t.Fatalf("sync did not stop after the initial failure: %s", output.String())
			}
		})
	}
}
