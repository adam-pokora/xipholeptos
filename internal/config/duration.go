package config

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Milliseconds is a helper type that unmarshals integer or string values into
// time.Duration expressed in milliseconds.
type Milliseconds time.Duration

// Duration converts the Milliseconds helper to a time.Duration.
func (m Milliseconds) Duration() time.Duration {
	return time.Duration(m)
}

// UnmarshalYAML implements yaml.Unmarshaler.
func (m *Milliseconds) UnmarshalYAML(value *yaml.Node) error {
	if value == nil {
		return nil
	}

	switch value.Kind {
	case yaml.ScalarNode:
		text := strings.TrimSpace(value.Value)
		if text == "" {
			return nil
		}
		if hasDurationUnit(text) {
			d, err := time.ParseDuration(text)
			if err != nil {
				return fmt.Errorf("parse duration %q: %w", text, err)
			}
			*m = Milliseconds(d)
			return nil
		}
		ms, err := strconv.Atoi(text)
		if err != nil {
			return fmt.Errorf("parse milliseconds %q: %w", text, err)
		}
		*m = Milliseconds(time.Duration(ms) * time.Millisecond)
		return nil
	default:
		return fmt.Errorf("unsupported YAML type for duration: %v", value.Kind)
	}
}

// Duration unmarshals Go duration strings (e.g. "5m", "24h") or millisecond integers.
type Duration time.Duration

// Duration converts to time.Duration.
func (d Duration) Duration() time.Duration {
	return time.Duration(d)
}

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	if value == nil {
		return nil
	}
	if value.Kind != yaml.ScalarNode {
		return fmt.Errorf("unsupported YAML type for duration: %v", value.Kind)
	}
	text := strings.TrimSpace(value.Value)
	if text == "" {
		return nil
	}
	if hasDurationUnit(text) {
		parsed, err := time.ParseDuration(text)
		if err != nil {
			return fmt.Errorf("parse duration %q: %w", text, err)
		}
		*d = Duration(parsed)
		return nil
	}
	ms, err := strconv.Atoi(text)
	if err != nil {
		return fmt.Errorf("parse duration %q: %w", text, err)
	}
	*d = Duration(time.Duration(ms) * time.Millisecond)
	return nil
}

func hasDurationUnit(value string) bool {
	units := []string{"ns", "us", "µs", "ms", "s", "m", "h"}
	for _, unit := range units {
		if strings.Contains(value, unit) {
			return true
		}
	}
	return false
}
