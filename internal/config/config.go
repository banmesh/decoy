package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

type Config struct {
	LogEnabled         bool
	LogPath            string
	LogMaxBytes        int64    // rotate when the active file exceeds this
	LogMaxFiles        int      // keep N rotated files
	LogBodyBytes       int      // max bytes of body to log; 0 = don't log body
	LogHeaders         bool     // log request headers
	LogHeaderAllowlist []string // if non-empty: only these headers are logged; implies headers-on
	PathFallback       bool     // route unmatched hosts by request path
	WAF                bool     // log OWASP CRS matches (detection only)
	WAFRulesFile       string   // optional custom Coraza rules file
}

func Load() (*Config, error) {
	c := &Config{
		LogPath:      env("DECOY_LOG", "/var/log/decoy/decoy.log"),
		WAFRulesFile: env("DECOY_WAF_RULES_FILE", ""),
	}
	var err error

	if c.LogEnabled, err = envBool("DECOY_LOG_ENABLED", true); err != nil {
		return nil, fmt.Errorf("DECOY_LOG_ENABLED: %w", err)
	}

	if c.LogMaxBytes, err = envInt64("DECOY_LOG_MAX_BYTES", 10*1024*1024); err != nil {
		return nil, fmt.Errorf("DECOY_LOG_MAX_BYTES: %w", err)
	}
	if c.LogMaxFiles, err = envInt("DECOY_LOG_MAX_FILES", 5); err != nil {
		return nil, fmt.Errorf("DECOY_LOG_MAX_FILES: %w", err)
	}
	if c.LogBodyBytes, err = envInt("DECOY_LOG_BODY_BYTES", 2048); err != nil {
		return nil, fmt.Errorf("DECOY_LOG_BODY_BYTES: %w", err)
	}
	if c.LogHeaders, err = envBool("DECOY_LOG_HEADERS", false); err != nil {
		return nil, fmt.Errorf("DECOY_LOG_HEADERS: %w", err)
	}
	c.LogHeaderAllowlist = envList("DECOY_LOG_HEADER_ALLOWLIST")
	if c.PathFallback, err = envBool("DECOY_PATH_FALLBACK", false); err != nil {
		return nil, fmt.Errorf("DECOY_PATH_FALLBACK: %w", err)
	}
	if c.WAF, err = envBool("DECOY_WAF", true); err != nil {
		return nil, fmt.Errorf("DECOY_WAF: %w", err)
	}
	return c, nil
}

// envList reads a comma-separated list; empty values are skipped.
func envList(k string) []string {
	v := os.Getenv(k)
	if v == "" {
		return nil
	}
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func envBool(s string, defaultVal bool) (bool, error) {
	val, ok := os.LookupEnv(s)
	if !ok {
		return defaultVal, nil
	}
	return strconv.ParseBool(val)
}

func envInt64(k string, def int64) (int64, error) {
	v := os.Getenv(k)
	if v == "" {
		return def, nil
	}
	return strconv.ParseInt(v, 10, 64)
}
func envInt(k string, def int) (int, error) {
	v := os.Getenv(k)
	if v == "" {
		return def, nil
	}
	return strconv.Atoi(v)
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
