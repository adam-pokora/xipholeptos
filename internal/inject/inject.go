package inject

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"xipholeptos/internal/config"
)

// Engine matches upstream rules and applies v1 inject styles.
type Engine struct {
	upstreams     []compiledUpstream
	clients       map[string]clientPolicy
	defaultPolicy config.UpstreamPolicyMode
}

type clientPolicy struct {
	allowed map[string]struct{}
	policy  config.UpstreamPolicyMode
}

type compiledUpstream struct {
	id            string
	credentialID  string
	tenantID      string
	secretField   string
	mode          config.CredentialMode
	roleIDField   string
	secretIDField string
	appRoleMount  string
	rules         []compiledRule
}

type compiledRule struct {
	methods map[string]struct{}
	url     *regexp.Regexp
	inject  config.UpstreamInjectConfig
}

// Result is a matched inject action plus credential lookup hints.
type Result struct {
	UpstreamID    string
	CredentialID  string
	TenantID      string
	SecretField   string
	Mode          config.CredentialMode
	RoleIDField   string
	SecretIDField string
	AppRoleMount  string
	Inject        config.UpstreamInjectConfig
	Matched       bool
}

// New builds an Engine from config.
func New(cfg *config.Config) (*Engine, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config required")
	}
	e := &Engine{
		defaultPolicy: cfg.UpstreamPolicy.Default,
		clients:       make(map[string]clientPolicy),
	}
	if e.defaultPolicy == "" {
		e.defaultPolicy = config.UpstreamPolicyPassthroughAllowlisted
	}
	for _, c := range cfg.Clients {
		cp := clientPolicy{
			allowed: make(map[string]struct{}),
			policy:  c.UpstreamPolicy,
		}
		for _, id := range c.AllowedUpstreams {
			cp.allowed[id] = struct{}{}
		}
		e.clients[c.ID] = cp
	}
	for _, up := range cfg.Upstreams {
		roleField, secretIDField, mount := up.Credential.AppRoleDefaults()
		cu := compiledUpstream{
			id:            up.ID,
			credentialID:  up.Credential.CredentialID,
			tenantID:      up.Credential.TenantID,
			secretField:   up.Credential.SecretField,
			mode:          up.Credential.NormalizedMode(),
			roleIDField:   roleField,
			secretIDField: secretIDField,
			appRoleMount:  mount,
		}
		for i, rule := range up.Rules {
			re, err := regexp.Compile(rule.Match.URL)
			if err != nil {
				return nil, fmt.Errorf("upstream %s rule %d: %w", up.ID, i, err)
			}
			methods := make(map[string]struct{})
			for _, m := range rule.Match.Methods {
				methods[strings.ToUpper(m)] = struct{}{}
			}
			cu.rules = append(cu.rules, compiledRule{
				methods: methods,
				url:     re,
				inject:  rule.Inject,
			})
		}
		e.upstreams = append(e.upstreams, cu)
	}
	return e, nil
}

var (
	// ErrPolicyDenied means the request is refused by inject policy (maps to 403).
	ErrPolicyDenied = errors.New("blocked by inject policy")
)

// Match finds the first inject rule for clientID against method+URL.
// Clients not listed in clients[] (including the anonymous client when
// client_auth is off) have no allowed upstreams.
func (e *Engine) Match(clientID, method string, u *url.URL) (Result, error) {
	if e == nil || u == nil {
		return Result{}, nil
	}
	full := u.String()
	method = strings.ToUpper(method)
	policy := e.defaultPolicy
	var allowed map[string]struct{}
	if cp, ok := e.clients[clientID]; ok {
		allowed = cp.allowed
		if cp.policy != "" {
			policy = cp.policy
		}
	}

	for _, up := range e.upstreams {
		if _, ok := allowed[up.id]; !ok {
			continue
		}
		for _, rule := range up.rules {
			if len(rule.methods) > 0 {
				if _, ok := rule.methods[method]; !ok {
					continue
				}
			}
			if !rule.url.MatchString(full) {
				continue
			}
			if !strings.EqualFold(u.Scheme, "https") && !rule.inject.AllowPlaintext {
				return Result{}, fmt.Errorf("%w: upstream %s rule matched plaintext %s request without allow_plaintext", ErrPolicyDenied, up.id, u.Scheme)
			}
			return Result{
				UpstreamID:    up.id,
				CredentialID:  up.credentialID,
				TenantID:      up.tenantID,
				SecretField:   up.secretField,
				Mode:          up.mode,
				RoleIDField:   up.roleIDField,
				SecretIDField: up.secretIDField,
				AppRoleMount:  up.appRoleMount,
				Inject:        rule.inject,
				Matched:       true,
			}, nil
		}
	}

	switch policy {
	case config.UpstreamPolicyDenyUnmatched, config.UpstreamPolicyRequireUpstreamRule:
		return Result{}, fmt.Errorf("%w: no upstream inject rule matched", ErrPolicyDenied)
	default:
		return Result{Matched: false}, nil
	}
}

// Apply mutates req according to inject config and secret. Never logs secret.
func Apply(req *http.Request, inj config.UpstreamInjectConfig, secret string) error {
	if req == nil {
		return fmt.Errorf("nil request")
	}
	if strings.TrimSpace(secret) == "" {
		return fmt.Errorf("empty secret")
	}
	switch strings.ToLower(strings.TrimSpace(inj.Type)) {
	case "bearer":
		header := inj.Header
		if header == "" {
			header = "Authorization"
		}
		if inj.StripIncoming {
			req.Header.Del(header)
		}
		req.Header.Set(header, "Bearer "+secret)
	case "static":
		if inj.Header == "" {
			return fmt.Errorf("static inject requires header")
		}
		if inj.StripIncoming {
			req.Header.Del(inj.Header)
		}
		req.Header.Set(inj.Header, secret)
	case "query":
		if inj.Param == "" {
			return fmt.Errorf("query inject requires param")
		}
		q := req.URL.Query()
		q.Set(inj.Param, secret)
		req.URL.RawQuery = q.Encode()
	case "body":
		return fmt.Errorf("body inject not supported in v1")
	default:
		return fmt.Errorf("unsupported inject type %q", inj.Type)
	}
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	return nil
}
