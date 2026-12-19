package config

import (
	"strings"
	"testing"
	"time"
)

func ladderCfg(mut func(*SandboxSleepConfig)) SandboxSleepConfig {
	c := SandboxSleepConfig{
		Tiers: []string{"hot", "cold"}, ResumeTimeout: "30s", ColdAfter: "1h",
		HotMaxPerNode: 4, HotMaxBytesPerNode: "16GiB", DemoteTimeout: "10m", AdvertMaxAge: "5m",
	}
	if mut != nil {
		mut(&c)
	}
	return c
}

// TestSleepConfigValidationFailsClosed has one row per ladder rule: every
// missing or contradictory ladder key is rejected, never defaulted.
func TestSleepConfigValidationFailsClosed(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*SandboxSleepConfig)
		want string
	}{
		{"hot_without_any_cap", func(c *SandboxSleepConfig) { c.HotMaxPerNode, c.HotMaxBytesPerNode = 0, "" }, "must be bounded"},
		{"hot_only_without_cap", func(c *SandboxSleepConfig) {
			c.Tiers, c.ColdAfter, c.DemoteTimeout = []string{"hot"}, "", ""
			c.HotMaxPerNode, c.HotMaxBytesPerNode = 0, ""
		}, "must be bounded"},
		{"ladder_missing_cold_after", func(c *SandboxSleepConfig) { c.ColdAfter = "" }, "cold_after is required"},
		{"ladder_missing_demote_timeout", func(c *SandboxSleepConfig) { c.DemoteTimeout = "" }, "demote_timeout is required"},
		{"warm_after_rejected", func(c *SandboxSleepConfig) { c.WarmAfter = "10m" }, "warm_after is not supported"},
		{"cold_after_without_ladder", func(c *SandboxSleepConfig) { c.Tiers, c.DemoteTimeout = []string{"hot"}, "" }, "cold_after requires both"},
		{"demote_timeout_without_ladder", func(c *SandboxSleepConfig) {
			c.Tiers, c.ColdAfter, c.HotMaxPerNode, c.HotMaxBytesPerNode = []string{"cold"}, "", 0, ""
		}, "demote_timeout requires both"},
		{"cap_without_hot", func(c *SandboxSleepConfig) { c.Tiers, c.ColdAfter, c.DemoteTimeout = []string{"cold"}, "", "" }, "require \"hot\""},
		{"cold_before_hot", func(c *SandboxSleepConfig) { c.Tiers = []string{"cold", "hot"} }, "highest first"},
		{"bad_cold_after", func(c *SandboxSleepConfig) { c.ColdAfter = "soon" }, "cold_after"},
		{"zero_cold_after_is_missing", func(c *SandboxSleepConfig) { c.ColdAfter = "0s" }, "positive duration"},
		{"negative_demote_timeout", func(c *SandboxSleepConfig) { c.DemoteTimeout = "-1m" }, "positive duration"},
		{"bad_advert_max_age", func(c *SandboxSleepConfig) { c.AdvertMaxAge = "x" }, "advert_max_age"},
		{"bad_bytes_cap", func(c *SandboxSleepConfig) { c.HotMaxBytesPerNode = "lots" }, "hot_max_bytes_per_node"},
		{"zero_bytes_cap", func(c *SandboxSleepConfig) { c.HotMaxBytesPerNode, c.HotMaxPerNode = "0", 0 }, "must be positive"},
		{"negative_count_cap", func(c *SandboxSleepConfig) { c.HotMaxPerNode = -1 }, "must not be negative"},
		{"advert_without_tiers", func(c *SandboxSleepConfig) { *c = SandboxSleepConfig{AdvertMaxAge: "5m"} }, "requires sandbox.sleep.tiers"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ladderCfg(tc.mut).Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want error containing %q", err, tc.want)
			}
		})
	}
	if err := ladderCfg(nil).Validate(); err != nil {
		t.Fatalf("valid ladder rejected: %v", err)
	}
	if err := ladderCfg(func(c *SandboxSleepConfig) { c.HotMaxBytesPerNode = "" }).Validate(); err != nil {
		t.Fatalf("count-only cap rejected: %v", err)
	}
	if err := ladderCfg(func(c *SandboxSleepConfig) { c.HotMaxPerNode = 0 }).Validate(); err != nil {
		t.Fatalf("bytes-only cap rejected: %v", err)
	}
	if err := (SandboxSleepConfig{}).Validate(); err != nil {
		t.Fatalf("disabled default rejected: %v", err)
	}
}

func TestSleepLadderParsedValues(t *testing.T) {
	c := ladderCfg(nil)
	if d, _ := c.ColdAfterDuration(); d != time.Hour {
		t.Fatalf("cold_after = %v", d)
	}
	if d, _ := c.DemoteTimeoutDuration(); d != 10*time.Minute {
		t.Fatalf("demote_timeout = %v", d)
	}
	if n, _ := c.HotMaxBytes(); n != 16<<30 {
		t.Fatalf("hot_max_bytes = %d", n)
	}
}

func TestParseByteSize(t *testing.T) {
	good := map[string]int64{"1024": 1024, "1KiB": 1024, "8 GiB": 8 << 30, "2MB": 2000000, "1TiB": 1 << 40, "5B": 5}
	for in, want := range good {
		if got, err := ParseByteSize(in); err != nil || got != want {
			t.Errorf("ParseByteSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "GiB", "-1GiB", "1.5GiB", "9999999999999999999TiB", "1 parsec"} {
		if _, err := ParseByteSize(in); err == nil {
			t.Errorf("ParseByteSize(%q) accepted", in)
		}
	}
}
