package recon

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/swiftmade/spar/scanner/internal/httpclient"
)

func TestHomePage(t *testing.T) {
	https, plain := &ResponseInfo{URL: "https", Status: 200}, &ResponseInfo{URL: "http", Status: 200}
	broken, refused := &ResponseInfo{Status: 503}, &ResponseInfo{Error: "connection refused"}
	for name, tc := range map[string]struct{ https, http, want *ResponseInfo }{
		"https first":                     {https, plain, https},
		"https fine, http broken":         {https, broken, https},
		"no https":                        {refused, plain, plain},
		"https broken, whatever http has": {broken, plain, nil},
		"no https, http broken":           {refused, broken, nil},
		"never fetched":                   {nil, nil, nil},
	} {
		info := &HTTPInfo{Home: map[string]*ResponseInfo{"https": tc.https, "http": tc.http}}
		if got := info.HomePage(); got != tc.want {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

func TestCrawlNamesPagesThatDidNotLoad(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(`<a href="/about">About</a><a href="/drops">Drops</a>`))
		case "/drops":
			panic(http.ErrAbortHandler)
		}
	}))
	defer srv.Close()
	got := crawlPages(context.Background(), httpclient.New(httpclient.Config{PerHostRPS: 200}), srv.URL+"/", PageCrawlOptions{DepthLimit: 1})
	if want := []string{srv.URL + "/drops"}; !reflect.DeepEqual(got.Unreached, want) || len(got.Pages) != 2 {
		t.Errorf("got %d pages and unreached %q, want 2 and %q", len(got.Pages), got.Unreached, want)
	}
}

func TestTLSVersionsTheServerNeverRefused(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	for name, tc := range map[string]struct {
		connections int // how many connections succeed; versions are tried newest first
		want        []string
	}{
		"old versions refused":  {4, nil},
		"connections cut short": {2, []string{"TLS 1.1", "TLS 1.0"}},
	} {
		left := tc.connections
		dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
			if left--; left < 0 {
				return nil, errors.New("connection timed out")
			}
			return new(net.Dialer).DialContext(ctx, network, addr)
		}
		var info TLSInfo
		gatherTLS(context.Background(), host, port, dial, &info)
		if !info.Reachable || len(info.WeakVersions) != 0 || !reflect.DeepEqual(info.UntestedVersions, tc.want) {
			t.Errorf("%s: got %+v, want untested %q", name, info, tc.want)
		}
	}
}
