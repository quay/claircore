package ovalutil

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/quay/claircore/test"
)

// Oracle's server rejects any User-Agent that contains "Fetcher".
func TestFetcherUserAgent(t *testing.T) {
	ctx := test.Logging(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua := r.UserAgent()
		if !strings.HasPrefix(ua, "claircore") || strings.Contains(ua, "Fetcher") {
			t.Errorf("unexpected User-Agent: %q", ua)
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	f := Fetcher{URL: u, Client: srv.Client(), Compression: CompressionNone}
	rc, _, err := f.Fetch(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := rc.Close(); err != nil {
		t.Error(err)
	}
}
