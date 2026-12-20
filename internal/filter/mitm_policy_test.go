package filter_test

import (
	"testing"

	"xipholeptos/internal/config"
	"xipholeptos/internal/filter"
)

func TestMITMPolicyOverride(t *testing.T) {
	f := false
	cfg := config.AllowlistConfig{
		Hosts: []config.HostEntry{
			{Host: "api.example.com"},
			{Host: "payments.example", MITM: &f},
			{Host: ".opaque.test", MITM: &f},
		},
	}
	p := filter.NewMITMPolicy(cfg, true)
	if !p.Enabled("api.example.com:443") {
		t.Fatal("expected mitm on")
	}
	if p.Enabled("payments.example:443") {
		t.Fatal("expected opaque")
	}
	if p.Enabled("foo.opaque.test:443") {
		t.Fatal("expected suffix opaque")
	}
}

func TestMITMPolicyUnmatchedOpaque(t *testing.T) {
	cfg := config.AllowlistConfig{
		Hosts:     []config.HostEntry{{Host: "api.example.com"}},
		Unmatched: config.AllowlistUnmatchedAllow,
	}
	p := filter.NewMITMPolicy(cfg, true)
	if !p.Enabled("api.example.com:443") {
		t.Fatal("expected mitm on listed host")
	}
	if p.Enabled("unknown.example:443") {
		t.Fatal("expected unmatched host to stay opaque")
	}
}
