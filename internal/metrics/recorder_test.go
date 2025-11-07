package metrics

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRecorderCounts(t *testing.T) {
	r := NewRecorder()
	r.RecordHTTPAllowed()
	r.RecordHTTPDenied()
	r.RecordCONNECTAllowed()
	r.RecordCONNECTDenied()
	r.RecordCONNECTDenied()

	req := httptest.NewRequest("GET", "http://metrics.local/metrics", nil)
	resp := httptest.NewRecorder()
	r.Handler().ServeHTTP(resp, req)

	if resp.Code != 200 {
		t.Fatalf("unexpected status %d", resp.Code)
	}

	body := resp.Body.String()
	assertContains(t, body, "xipholeptos_http_requests_allowed 1")
	assertContains(t, body, "xipholeptos_http_requests_denied 1")
	assertContains(t, body, "xipholeptos_connect_requests_allowed 1")
	assertContains(t, body, "xipholeptos_connect_requests_denied 2")
}

func assertContains(t *testing.T, content, fragment string) {
	t.Helper()
	if !strings.Contains(content, fragment) {
		t.Fatalf("expected to find %q in %q", fragment, content)
	}
}
