package config

import (
	"strings"
	"testing"
)

func TestV062NewOptionDefaultsAndValidation(t *testing.T) {
	cfg, err := ParseYAML(nil)
	if err != nil {
		t.Fatalf("default config must validate: %v", err)
	}
	if cfg.StreamHijackHoldMS != DefaultStreamHijackHoldMS || cfg.CloudSessionCleanup {
		t.Fatalf("unexpected defaults: hold=%d cleanup=%v", cfg.StreamHijackHoldMS, cfg.CloudSessionCleanup)
	}

	cfg, err = ParseYAML([]byte("stream_hijack_hold_ms: 0\ncloud_session_cleanup: true\n"))
	if err != nil || cfg.StreamHijackHoldMS != 0 || !cfg.CloudSessionCleanup {
		t.Fatalf("explicit values must be honoured: hold=%d cleanup=%v err=%v", cfg.StreamHijackHoldMS, cfg.CloudSessionCleanup, err)
	}

	for _, bad := range []string{"stream_hijack_hold_ms: -1\n", "stream_hijack_hold_ms: 2001\n"} {
		if _, err := ParseYAML([]byte(bad)); err == nil || !strings.Contains(err.Error(), "stream_hijack_hold_ms") {
			t.Fatalf("expected range error for %q, got %v", bad, err)
		}
	}
}
