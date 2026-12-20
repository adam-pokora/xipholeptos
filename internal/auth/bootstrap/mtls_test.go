package bootstrap_test

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/http"
	"testing"

	"xipholeptos/internal/auth/bootstrap"
)

func TestMTLSMapsCN(t *testing.T) {
	a := bootstrap.NewMTLS("cn")
	req := &http.Request{TLS: &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{{
			Subject: pkix.Name{CommonName: "service-a"},
		}},
	}}
	id, err := a.Authenticate(req.Context(), req)
	if err != nil || id != "service-a" {
		t.Fatalf("id=%q err=%v", id, err)
	}
}

func TestMTLSNotApplicableWithoutTLS(t *testing.T) {
	a := bootstrap.NewMTLS("cn")
	req := &http.Request{}
	_, err := a.Authenticate(req.Context(), req)
	if err != bootstrap.ErrNotApplicable {
		t.Fatalf("err=%v", err)
	}
}
