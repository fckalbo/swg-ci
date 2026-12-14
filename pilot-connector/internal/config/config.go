package config

import (
	"os"
	"strconv"
	"time"
)

// Config is local agent configuration (env-driven).
type Config struct {
	StateDir        string
	ReconcileEvery  time.Duration
	InsecureSkipTLS bool
	CACertPath      string
	ServiceMode     bool
}

func Load() Config {
	every := 45 * time.Second
	if v := os.Getenv("SWG_AGENT_RECONCILE_SEC"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			every = time.Duration(n) * time.Second
		}
	}
	return Config{
		StateDir:        os.Getenv("PILOT_STATE_DIR"),
		ReconcileEvery:  every,
		InsecureSkipTLS: os.Getenv("PILOT_INSECURE_SKIP_VERIFY") == "1",
		CACertPath:      os.Getenv("PILOT_CA_CERT"),
		ServiceMode:     os.Getenv("SWG_AGENT_SERVICE") == "1",
	}
}
