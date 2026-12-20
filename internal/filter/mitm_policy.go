package filter

import (
	"net"
	"strings"

	"xipholeptos/internal/config"
)

// MITMPolicy resolves per-host MITM overrides from the allowlist.
type MITMPolicy struct {
	global         bool
	allowUnmatched bool
	exact          map[string]*bool // hostname (lower) -> override
	suffix         map[string]*bool // suffix without leading dot
}

// NewMITMPolicy builds a policy from allowlist host entries and global MITM flag.
func NewMITMPolicy(cfg config.AllowlistConfig, globalMITM bool) *MITMPolicy {
	p := &MITMPolicy{
		global:         globalMITM,
		allowUnmatched: cfg.AllowUnmatched(),
		exact:          make(map[string]*bool),
		suffix:         make(map[string]*bool),
	}
	for _, e := range cfg.Hosts {
		host := strings.TrimSpace(e.Host)
		if host == "" {
			continue
		}
		if strings.HasPrefix(host, ".") {
			suf := strings.ToLower(strings.TrimPrefix(host, "."))
			if h, _, err := net.SplitHostPort(suf); err == nil {
				suf = h
			}
			p.suffix[suf] = e.MITM
			continue
		}
		h := host
		if strings.Contains(h, "://") {
			continue // scheme-specific rules inherit global unless we parse; skip overrides
		}
		name := h
		if nh, _, err := net.SplitHostPort(h); err == nil {
			name = nh
		}
		p.exact[strings.ToLower(name)] = e.MITM
	}
	return p
}

// Enabled reports whether MITM should run for a CONNECT authority.
func (p *MITMPolicy) Enabled(authority string) bool {
	if p == nil {
		return false
	}
	host := authority
	if h, _, err := net.SplitHostPort(authority); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if ov, ok := p.exact[host]; ok {
		if ov != nil {
			return *ov
		}
		return p.global
	}
	listed := false
	for suf, ov := range p.suffix {
		if host == suf || strings.HasSuffix(host, "."+suf) {
			listed = true
			if ov != nil {
				return *ov
			}
		}
	}
	// Unlisted destinations forwarded by allowlist.unmatched=allow stay opaque
	// so injection hosts can keep global MITM without intercepting everything else.
	if p.allowUnmatched && !listed {
		return false
	}
	return p.global
}
