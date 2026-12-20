package filter

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"xipholeptos/internal/config"
)

// Matcher evaluates requests against the configured allowlist rules.
type Matcher struct {
	allowUnmatched bool
	pathRules      map[pathKey][]pathRule
	hostRules      map[string]*hostMatcher
	suffixRules    map[string]*suffixEntry
	regexRules     []*regexp.Regexp
}

// New builds a Matcher from the provided allowlist configuration.
func New(cfg config.AllowlistConfig) (*Matcher, error) {
	m := &Matcher{
		allowUnmatched: cfg.AllowUnmatched(),
		pathRules:      make(map[pathKey][]pathRule),
		hostRules:      make(map[string]*hostMatcher),
		suffixRules:    make(map[string]*suffixEntry),
	}

	for _, entry := range cfg.Hosts {
		host := strings.TrimSpace(entry.Host)
		if host == "" {
			continue
		}
		if err := m.addHostRule(host); err != nil {
			return nil, err
		}
	}

	for _, prefix := range cfg.HTTPPathPrefixes {
		prefix = strings.TrimSpace(prefix)
		if prefix == "" {
			continue
		}
		if err := m.addPathRule(prefix); err != nil {
			return nil, err
		}
	}

	for _, pattern := range cfg.Regex {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" {
			continue
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("compile allowlist regex %q: %w", pattern, err)
		}
		m.regexRules = append(m.regexRules, re)
	}

	return m, nil
}

// AllowURL evaluates an absolute URL (scheme + host) for HTTP requests.
func (m *Matcher) AllowURL(u *url.URL) bool {
	if m == nil || u == nil {
		return false
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme == "" {
		return false
	}

	hostPort := u.Host
	if hostPort == "" {
		hostPort = u.Hostname()
		if port := u.Port(); port != "" {
			hostPort = net.JoinHostPort(hostPort, port)
		}
	}

	host, port, hasPort, err := splitHostPortLoose(hostPort)
	if err != nil {
		return false
	}
	host = strings.ToLower(host)
	port, err = normalizePort(port)
	if err != nil {
		return false
	}
	port = ensurePort(scheme, port, hasPort)
	if port == "" {
		return false
	}

	path := u.Path
	if path == "" {
		path = "/"
	}

	if m.matchPath(scheme, host, port, path) {
		return true
	}

	if m.matchHost(scheme, host, port) {
		return true
	}

	if m.matchSuffix(scheme, host, port) {
		return true
	}

	if m.matchRegex(urlStringForRegex(scheme, host, port, hasPort, path, u.RawQuery)) {
		return true
	}

	return m.allowUnmatched
}

// AllowConnect evaluates a CONNECT authority (host:port) for HTTPS.
func (m *Matcher) AllowConnect(authority string) bool {
	if m == nil {
		return false
	}
	authority = strings.TrimSpace(authority)
	if authority == "" {
		return false
	}

	host, port, _, err := splitHostPortLoose(authority)
	if err != nil {
		return false
	}
	host = strings.ToLower(host)
	port, err = normalizePort(port)
	if err != nil {
		return false
	}
	if port == "" {
		// CONNECT without explicit port defaults to 443
		port = defaultPortForScheme("https")
	}

	if m.matchHost("https", host, port) {
		return true
	}

	if m.matchSuffix("https", host, port) {
		return true
	}

	if m.matchRegex(urlStringForRegex("https", host, port, true, "", "")) {
		return true
	}

	return m.allowUnmatched
}

func (m *Matcher) addHostRule(value string) error {
	if strings.HasPrefix(value, ".") {
		return m.addSuffixRule(value)
	}

	rule, err := parseHostRule(value)
	if err != nil {
		return err
	}

	hm := m.hostRules[rule.host]
	if hm == nil {
		hm = &hostMatcher{}
		m.hostRules[rule.host] = hm
	}
	return hm.add(rule)
}

func (m *Matcher) addSuffixRule(value string) error {
	trimmed := strings.TrimPrefix(value, ".")
	if trimmed == "" {
		return fmt.Errorf("invalid host suffix rule %q", value)
	}

	host, port, hasPort, err := splitHostPortLoose(trimmed)
	if err != nil {
		return fmt.Errorf("invalid host suffix rule %q: %w", value, err)
	}
	host = strings.ToLower(host)
	if host == "" {
		return fmt.Errorf("invalid host suffix rule %q: host required", value)
	}
	port, err = normalizePort(port)
	if err != nil {
		return fmt.Errorf("invalid host suffix rule %q: %w", value, err)
	}

	entry := m.suffixRules[host]
	if entry == nil {
		entry = &suffixEntry{matcher: &hostMatcher{}, includeRoot: true}
		m.suffixRules[host] = entry
	}
	rule := hostRule{host: host, port: port}
	if !hasPort {
		rule.port = ""
	}

	return entry.matcher.add(rule)
}

func (m *Matcher) addPathRule(value string) error {
	u, err := url.Parse(value)
	if err != nil {
		return fmt.Errorf("invalid http path prefix %q: %w", value, err)
	}
	if u.Scheme == "" {
		return fmt.Errorf("invalid http path prefix %q: scheme required", value)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("invalid http path prefix %q: unsupported scheme %q", value, scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("invalid http path prefix %q: host required", value)
	}

	host, port, hasPort, err := splitHostPortLoose(u.Host)
	if err != nil {
		return fmt.Errorf("invalid http path prefix %q: %w", value, err)
	}
	host = strings.ToLower(host)
	port, err = normalizePort(port)
	if err != nil {
		return fmt.Errorf("invalid http path prefix %q: %w", value, err)
	}
	port = ensurePort(scheme, port, hasPort)
	if port == "" {
		return fmt.Errorf("invalid http path prefix %q: port resolution failed", value)
	}

	path := u.Path
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	key := pathKey{scheme: scheme, host: host, port: port}
	entry := pathRule{prefix: path, isDir: strings.HasSuffix(path, "/")}
	m.pathRules[key] = append(m.pathRules[key], entry)
	return nil
}

func (m *Matcher) matchPath(scheme, host, port, path string) bool {
	key := pathKey{scheme: scheme, host: host, port: port}
	entries := m.pathRules[key]
	if len(entries) == 0 {
		return false
	}
	for _, rule := range entries {
		if rule.matches(path) {
			return true
		}
	}
	return false
}

func (m *Matcher) matchHost(scheme, host, port string) bool {
	matcher := m.hostRules[host]
	if matcher == nil {
		return false
	}
	return matcher.match(scheme, port)
}

func (m *Matcher) matchSuffix(scheme, host, port string) bool {
	if len(m.suffixRules) == 0 {
		return false
	}
	if entry := m.suffixRules[host]; entry != nil && entry.includeRoot {
		if entry.matcher.match(scheme, port) {
			return true
		}
	}
	for i := 0; i < len(host); i++ {
		if host[i] != '.' {
			continue
		}
		suffix := host[i+1:]
		entry := m.suffixRules[suffix]
		if entry != nil && entry.matcher.match(scheme, port) {
			return true
		}
	}
	return false
}

func (m *Matcher) matchRegex(target string) bool {
	if len(m.regexRules) == 0 {
		return false
	}
	for _, re := range m.regexRules {
		if re.MatchString(target) {
			return true
		}
	}
	return false
}

func urlStringForRegex(scheme, host, port string, hadPort bool, path, rawQuery string) string {
	authority := host
	if port != "" {
		if hadPort || port != defaultPortForScheme(scheme) {
			if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
				authority = "[" + host + "]"
			}
			authority = authority + ":" + port
		}
	}
	if path == "" {
		path = "/"
	}
	if rawQuery != "" {
		return fmt.Sprintf("%s://%s%s?%s", scheme, authority, path, rawQuery)
	}
	return fmt.Sprintf("%s://%s%s", scheme, authority, path)
}

type pathKey struct {
	scheme string
	host   string
	port   string
}

type pathRule struct {
	prefix string
	isDir  bool
}

func (p pathRule) matches(path string) bool {
	if !strings.HasPrefix(path, p.prefix) {
		return false
	}
	if p.isDir || len(path) == len(p.prefix) {
		return true
	}
	if strings.HasSuffix(p.prefix, "/") {
		return true
	}
	if len(path) > len(p.prefix) && path[len(p.prefix)] == '/' {
		return true
	}
	return false
}

type hostMatcher struct {
	anyPort bool
	ports   map[string]struct{}
	schemes map[string]*schemeMatcher
}

type schemeMatcher struct {
	anyPort bool
	ports   map[string]struct{}
}

func (h *hostMatcher) add(rule hostRule) error {
	if h == nil {
		return errors.New("nil host matcher")
	}
	if rule.port == "" {
		if rule.scheme == "" {
			h.anyPort = true
		} else {
			if h.schemes == nil {
				h.schemes = make(map[string]*schemeMatcher)
			}
			sm := h.schemes[rule.scheme]
			if sm == nil {
				sm = &schemeMatcher{}
				h.schemes[rule.scheme] = sm
			}
			sm.anyPort = true
		}
		return nil
	}

	if rule.scheme == "" {
		if h.ports == nil {
			h.ports = make(map[string]struct{})
		}
		h.ports[rule.port] = struct{}{}
		return nil
	}

	if h.schemes == nil {
		h.schemes = make(map[string]*schemeMatcher)
	}
	sm := h.schemes[rule.scheme]
	if sm == nil {
		sm = &schemeMatcher{}
		h.schemes[rule.scheme] = sm
	}
	if sm.ports == nil {
		sm.ports = make(map[string]struct{})
	}
	sm.ports[rule.port] = struct{}{}
	return nil
}

func (h *hostMatcher) match(scheme, port string) bool {
	if h == nil {
		return false
	}
	if h.anyPort {
		return true
	}
	if h.ports != nil {
		if _, ok := h.ports[port]; ok {
			return true
		}
	}
	if sm := h.schemes[scheme]; sm != nil {
		if sm.anyPort {
			return true
		}
		if sm.ports != nil {
			if _, ok := sm.ports[port]; ok {
				return true
			}
		}
	}
	return false
}

type suffixEntry struct {
	matcher     *hostMatcher
	includeRoot bool
}

type hostRule struct {
	scheme string
	host   string
	port   string
}

func parseHostRule(value string) (hostRule, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return hostRule{}, errors.New("empty host rule")
	}

	if strings.Contains(trimmed, "://") {
		u, err := url.Parse(trimmed)
		if err != nil {
			return hostRule{}, fmt.Errorf("invalid host rule %q: %w", value, err)
		}
		if u.Scheme == "" || u.Host == "" {
			return hostRule{}, fmt.Errorf("invalid host rule %q: missing scheme or host", value)
		}
		scheme := strings.ToLower(u.Scheme)
		host, port, hasPort, err := splitHostPortLoose(u.Host)
		if err != nil {
			return hostRule{}, fmt.Errorf("invalid host rule %q: %w", value, err)
		}
		host = strings.ToLower(host)
		port, err = normalizePort(port)
		if err != nil {
			return hostRule{}, fmt.Errorf("invalid host rule %q: %w", value, err)
		}
		port = ensurePort(scheme, port, hasPort)
		if host == "" || port == "" {
			return hostRule{}, fmt.Errorf("invalid host rule %q: host and port required", value)
		}
		return hostRule{scheme: scheme, host: host, port: port}, nil
	}

	host, port, hasPort, err := splitHostPortLoose(trimmed)
	if err != nil {
		return hostRule{}, fmt.Errorf("invalid host rule %q: %w", value, err)
	}
	host = strings.ToLower(host)
	if host == "" {
		return hostRule{}, fmt.Errorf("invalid host rule %q: host required", value)
	}
	port, err = normalizePort(port)
	if err != nil {
		return hostRule{}, fmt.Errorf("invalid host rule %q: %w", value, err)
	}
	if !hasPort {
		port = ""
	}
	return hostRule{host: host, port: port}, nil
}

func splitHostPortLoose(value string) (host string, port string, hasPort bool, err error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", "", false, errors.New("empty host value")
	}

	if strings.HasPrefix(value, "[") {
		h, p, err := net.SplitHostPort(value)
		if err != nil {
			if isMissingPortError(err) {
				return strings.Trim(value, "[]"), "", false, nil
			}
			return "", "", false, err
		}
		return strings.TrimPrefix(strings.TrimSuffix(h, "]"), "["), p, true, nil
	}

	if strings.Count(value, ":") > 1 {
		// Likely an IPv6 literal without brackets.
		return value, "", false, nil
	}

	h, p, err := net.SplitHostPort(value)
	if err != nil {
		if isMissingPortError(err) || isTooManyColonsError(err) {
			return value, "", false, nil
		}
		return "", "", false, err
	}
	return h, p, true, nil
}

func isMissingPortError(err error) bool {
	addrErr, ok := err.(*net.AddrError)
	return ok && addrErr.Err == "missing port in address"
}

func isTooManyColonsError(err error) bool {
	addrErr, ok := err.(*net.AddrError)
	return ok && addrErr.Err == "too many colons in address"
}

func normalizePort(port string) (string, error) {
	if port == "" {
		return "", nil
	}
	val, err := strconv.Atoi(port)
	if err != nil {
		return "", err
	}
	if val <= 0 || val > 65535 {
		return "", fmt.Errorf("port out of range: %d", val)
	}
	return strconv.Itoa(val), nil
}

func ensurePort(scheme, port string, hasPort bool) string {
	if port != "" {
		return port
	}
	if !hasPort {
		return defaultPortForScheme(scheme)
	}
	return ""
}

func defaultPortForScheme(scheme string) string {
	switch scheme {
	case "http":
		return "80"
	case "https":
		return "443"
	default:
		return ""
	}
}
