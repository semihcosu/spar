package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/recon"
	"github.com/swiftmade/spar/scanner/report"
)

type recorder struct {
	mu     sync.Mutex
	events []report.Event
}

func (r *recorder) OnEvent(e report.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

func (r *recorder) findings() []finding.Finding {
	var out []finding.Finding
	for _, e := range r.events {
		if e.Kind == report.EventFinding {
			out = append(out, *e.Finding)
		}
	}
	return out
}

// end returns the check's check.end event, or nil if it never ran.
func (r *recorder) end(check string) *report.Event {
	for i, e := range r.events {
		if e.Kind == report.EventCheckEnd && e.CheckID == check {
			return &r.events[i]
		}
	}
	return nil
}

// site answers each path with its handler, and everything else with 404.
type site map[string]http.HandlerFunc

func (s site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h, ok := s[r.URL.Path]; ok {
		h(w, r)
		return
	}
	http.NotFound(w, r)
}

func body(contentType, text string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", contentType)
		_, _ = w.Write([]byte(text))
	}
}

func status(code int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
}

func drop(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }

func scan(t *testing.T, h http.Handler, only string) *recorder {
	t.Helper()
	srv := httptest.NewServer(h)
	defer srv.Close()
	rec := &recorder{}
	err := Scan(context.Background(), Target{Host: strings.TrimPrefix(srv.URL, "http://"), Scheme: "http"}, ScanOptions{
		AllowPrivateIPs:          true,
		PageCrawlLimit:           -1,
		PerHostRequestsPerSecond: 200,
		DNSServer:                "127.0.0.1:1", // nothing listens here: no test depends on the network
		Only:                     []string{only},
	}, rec)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

const (
	passes       = "passes"
	fails        = "fails"
	inconclusive = "inconclusive"
	// The check reports what it found, and says that it could not look everywhere.
	failsPartly = "fails, but incomplete"
)

func verdict(t *testing.T, rec *recorder, check string) string {
	t.Helper()
	end := rec.end(check)
	if end == nil {
		t.Fatalf("%s never ended", check)
	}
	if end.Skipped && end.SkipNote == "" {
		t.Errorf("%s was skipped without a reason", check)
	}
	found := rec.findings()
	switch {
	case len(found) == 0 && end.Skipped:
		return inconclusive
	case len(found) == 0:
		return passes
	case found[0].Outcome == finding.OutcomeFail && end.Skipped:
		return failsPartly
	case found[0].Outcome == finding.OutcomeFail:
		return fails
	case end.Skipped:
		return "passes, but incomplete"
	}
	return passes
}

const (
	envFile     = "APP_KEY=example\nDB_HOST=db.example.com\nDB_NAME=acme\n"
	sqlDump     = "-- MySQL dump 10.13\n"
	sourceMap   = `{"version":3,"sources":["app.ts"],"mappings":""}`
	fakeAWSKey  = "AKIAEXAMPLEEXAMPLE00"
	introBlock  = `{"errors":[{"message":"GraphQL introspection is not allowed"}]}`
	introOpen   = `{"data":{"__schema":{"types":[{"name":"Query","kind":"OBJECT"}]}}}`
	swaggerPage = `<div id="swagger-ui"></div>`
	adminSpec   = `{"openapi":"3.0.0","paths":{"/admin/users":{}}}`
)

func TestPassNeedsAnswers(t *testing.T) {
	home := body("text/html", "<h1>Acme</h1>")
	page := func(html string) http.HandlerFunc { return body("text/html", html) }
	env := func(h http.HandlerFunc) site { return site{"/": home, "/.env": h} }

	for name, tc := range map[string]struct {
		check string
		site  site
		want  string
	}{
		"healthy site":          {"exposure.env", site{"/": home}, passes},
		"public file":           {"exposure.env", env(body("text/plain", envFile)), fails},
		"catch-all page":        {"exposure.env", env(home), passes},
		"401":                   {"exposure.env", env(status(401)), passes},
		"403":                   {"exposure.env", env(status(403)), passes},
		"410":                   {"exposure.env", env(status(410)), passes},
		"redirect to the home":  {"exposure.env", env(http.RedirectHandler("/", 302).ServeHTTP), passes},
		"redirect to elsewhere": {"exposure.env", env(http.RedirectHandler("https://login.example.com/", 302).ServeHTTP), passes},
		"429":                   {"exposure.env", env(status(429)), inconclusive},
		"500":                   {"exposure.env", env(status(500)), inconclusive},
		"503":                   {"exposure.env", env(status(503)), inconclusive},
		"dropped connection":    {"exposure.env", env(drop), inconclusive},

		"one of many paths fails": {"exposure.backup-files", site{"/": home, "/backup.sql": drop}, inconclusive},
		"one path hits, another fails": {
			"exposure.backup-files", site{"/": home, "/backup.sql": drop, "/dump.sql": body("text/plain", sqlDump)}, fails,
		},

		"vcs files: all answered": {"exposure.vcs-files", site{"/": home}, passes},
		"vcs files: one fails":    {"exposure.vcs-files", site{"/": home, "/.npmrc": status(503)}, inconclusive},
		"vcs files: hit and failure": {
			"exposure.vcs-files", site{"/": home, "/.npmrc": status(503), "/.gitignore": body("text/plain", "*.log\n")}, fails,
		},

		"openapi: all answered": {"exposure.openapi-docs", site{"/": home, "/docs": page(swaggerPage)}, passes},
		"openapi: one fails":    {"exposure.openapi-docs", site{"/": home, "/openapi.json": status(503)}, inconclusive},
		"openapi: public docs found, but the spec that may list admin routes fails": {
			"exposure.openapi-docs", site{"/": home, "/docs": page(swaggerPage), "/openapi.json": status(503)}, inconclusive,
		},
		"openapi: admin routes found": {
			"exposure.openapi-docs", site{"/": home, "/docs": status(503), "/openapi.json": body("application/json", adminSpec)}, fails,
		},

		"graphql: introspection blocked": {"graphql.introspection", site{"/": home, "/graphql": body("application/json", introBlock)}, passes},
		"graphql: blocked on one endpoint, another fails": {
			"graphql.introspection", site{"/": home, "/graphql": body("application/json", introBlock), "/api/graphql": status(502)}, inconclusive,
		},
		"graphql: open on one endpoint, another fails": {
			"graphql.introspection", site{"/": home, "/graphql": body("application/json", introOpen), "/api/graphql": status(502)}, fails,
		},

		"source maps: none": {
			"source-maps", site{"/": page(`<script src="/a.js"></script>`), "/a.js": body("text/javascript", "1")}, passes,
		},
		"source maps: script is gone": {"source-maps", site{"/": page(`<script src="/a.js"></script>`)}, passes},
		"source maps: map fails": {
			"source-maps", site{"/": page(`<script src="/a.js"></script>`), "/a.js": body("text/javascript", "1"), "/a.js.map": status(503)}, inconclusive,
		},
		"source maps: script fails": {
			"source-maps", site{"/": page(`<script src="/a.js"></script>`), "/a.js": drop}, inconclusive,
		},
		"source maps: inlined in the script": {
			"source-maps", site{"/": page(`<script src="/a.js"></script>`), "/a.js": body("text/javascript", "1\n//# sourceMappingURL=data:application/json;base64,e30=\n")}, passes,
		},
		"source maps: hit and failure": {
			"source-maps", site{
				"/":         page(`<script src="/a.js"></script><script src="/b.js"></script>`),
				"/a.js":     body("text/javascript", "1"),
				"/a.js.map": body("application/json", sourceMap),
				"/b.js":     status(503),
			}, fails,
		},

		"leaked keys: none": {
			"leak.credentials", site{"/": page(`<script src="/a.js"></script>`), "/a.js": body("text/javascript", `require("node:fs")`)}, passes,
		},
		"leaked keys: script fails": {
			"leak.credentials", site{"/": page(`<script src="/a.js"></script>`), "/a.js": status(503)}, inconclusive,
		},
		// Each key is a finding of its own, so one found must not vouch for the script that failed.
		"leaked keys: key in the page, script fails": {
			"leak.credentials", site{"/": page(`<script>k="` + fakeAWSKey + `"</script><script src="/a.js"></script>`), "/a.js": drop}, failsPartly,
		},
	} {
		t.Run(name, func(t *testing.T) {
			if got := verdict(t, scan(t, tc.site, tc.check), tc.check); got != tc.want {
				t.Errorf("%s %s, want: %s", tc.check, got, tc.want)
			}
		})
	}
}

func TestSiteAnsweringOnlyServerErrorsIsUnreachable(t *testing.T) {
	rec := scan(t, status(503), "exposure.env")
	found := rec.findings()
	if len(found) != 1 || found[0].CatalogID != "scan.unreachable" {
		t.Fatalf("got findings %+v, want only scan.unreachable", found)
	}
	if !strings.Contains(found[0].Subtitle, "503") {
		t.Errorf("subtitle does not say what the site answered: %q", found[0].Subtitle)
	}
	if rec.end("exposure.env") != nil {
		t.Error("checks ran against a site that only answers 503")
	}
}

func TestUnreachableSiteThatNeverAnswered(t *testing.T) {
	found := scan(t, http.HandlerFunc(drop), "exposure.env").findings()
	if len(found) != 1 || found[0].CatalogID != "scan.unreachable" {
		t.Fatalf("got findings %+v, want only scan.unreachable", found)
	}
	if !strings.Contains(found[0].Subtitle, "neither https:// nor http:// answered") {
		t.Errorf("got subtitle %q", found[0].Subtitle)
	}
}

func TestHomeReachable(t *testing.T) {
	ok, broken := &recon.ResponseInfo{Status: 200}, &recon.ResponseInfo{Status: 502}
	refused := &recon.ResponseInfo{Error: "connection refused"}
	for name, tc := range map[string]struct {
		https, http *recon.ResponseInfo
		want        bool
	}{
		"both fine":                 {ok, ok, true},
		"https broken, http fine":   {broken, ok, true},
		"https fine, http broken":   {ok, broken, true},
		"https broken, http closed": {broken, refused, false},
		"both broken":               {broken, broken, false},
		"a 404 home is an answer":   {&recon.ResponseInfo{Status: 404}, refused, true},
	} {
		r := &recon.Result{HTTP: recon.HTTPInfo{Home: map[string]*recon.ResponseInfo{"https": tc.https, "http": tc.http}}}
		if got := homeReachable(r); got != tc.want {
			t.Errorf("%s: got %t", name, got)
		}
	}
}

func TestCheckCutShortByTheTimeoutIsNotClean(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	home := func(w http.ResponseWriter, r *http.Request) { body("text/html", "<h1>Acme</h1>")(w, r) }
	srv := httptest.NewServer(site{"/": home, "/favicon.ico": func(http.ResponseWriter, *http.Request) { cancel() }})
	defer srv.Close()
	rec := &recorder{}
	_ = Scan(ctx, Target{Host: strings.TrimPrefix(srv.URL, "http://"), Scheme: "http"}, ScanOptions{
		AllowPrivateIPs: true, PageCrawlLimit: -1, PerHostRequestsPerSecond: 200, DNSServer: "127.0.0.1:1", Only: []string{"leak.credentials"},
	}, rec)
	if got := verdict(t, rec, "leak.credentials"); got != inconclusive {
		t.Errorf("got: %s", got)
	}
}
