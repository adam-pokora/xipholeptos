package config

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// HostEntry is an allowlist host rule. YAML may be a plain string or a mapping
// with optional mitm override (false = opaque CONNECT tunnel).
type HostEntry struct {
	Host string `yaml:"host"`
	// MITM is optional. nil means follow global https.mitm_enabled.
	// Explicit false forces an opaque tunnel for this host.
	MITM *bool `yaml:"mitm"`
}

// UnmarshalYAML accepts either a scalar host string or a {host, mitm} object.
func (h *HostEntry) UnmarshalYAML(value *yaml.Node) error {
	if value == nil {
		return nil
	}
	switch value.Kind {
	case yaml.ScalarNode:
		h.Host = strings.TrimSpace(value.Value)
		h.MITM = nil
		return nil
	case yaml.MappingNode:
		type raw HostEntry
		var decoded raw
		if err := value.Decode(&decoded); err != nil {
			return fmt.Errorf("decode host entry: %w", err)
		}
		decoded.Host = strings.TrimSpace(decoded.Host)
		*h = HostEntry(decoded)
		if h.Host == "" {
			return fmt.Errorf("host entry requires host")
		}
		return nil
	default:
		return fmt.Errorf("unsupported YAML type for host entry: %v", value.Kind)
	}
}

// MITMEnabled reports whether MITM should apply for this entry given the global default.
func (h HostEntry) MITMEnabled(globalMITM bool) bool {
	if h.MITM != nil {
		return *h.MITM
	}
	return globalMITM
}

// Hosts builds HostEntry values from plain host strings (tests and simple configs).
func Hosts(names ...string) []HostEntry {
	out := make([]HostEntry, 0, len(names))
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		out = append(out, HostEntry{Host: n})
	}
	return out
}
