package apps

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/finding/catalog"
	"github.com/swiftmade/spar/scanner/internal/httpclient"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

// Every check here that shows some of what it found, against a file with the secret "fake1" in it.
func TestPreviewsHoldNoSecrets(t *testing.T) {
	cat, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		check      scancore.PathProbe
		path, body string
		keeps      string
	}{
		{wpConfigBackup, "/wp-config.php.bak", "<?php\ndefine('DB_NAME', 'shop');\ndefine('DB_USER', 'bob');\ndefine('DB_PASSWORD', 'fake1');", "DB_PASSWORD"},
		{wpDebugLog, "/wp-content/debug.log", "[12-Jan-2026 14:01:42 UTC] PHP Warning:  mysqli(): failed in /var/www/db.php\n[12-Jan-2026 14:01:42 UTC] login with password: fake1\n", "PHP Warning:  mysqli(): failed in /var/www/db.php"},
		{joomlaConfigBackup, "/configuration.php.bak", "<?php class JConfig { public $user = 'bob'; public $password = 'fake1'; public $secret = 'fake1'; }", "$password"},
		{actuatorExposed, "/actuator/env", `{"activeProfiles":[],"propertySources":[{"name":"env","properties":{"DB_PASSWORD":{"value":"fake1"}}}]}`, "DB_PASSWORD"},
		{actuatorExposed, "/actuator/heapdump", "JAVA PROFILE 1.0.2\x00\x00\x00\x04password\x00fake1", "binary"},
		{renderConfigExposed, "/render.yaml", "services:\n  - type: web\n    envVars:\n      - key: API_KEY\n        value: fake1\n", "envVars"},
		{railwayConfigExposed, "/railway.toml", "[build]\n[deploy]\nstartCommand = \"TOKEN=fake1 node .\"\n", "startCommand"},
		{netlifyConfigExposed, "/_headers", "/admin\n  X-Frame-Options: DENY\n  Basic-Auth: bob:fake1\n", "Basic-Auth"},
		{vercelConfigExposed, "/vercel.json", `{"env":{"API_KEY":"fake1"},"rewrites":[]}`, "API_KEY"},
		{railsInfoExposed, "/rails/info/properties", "Rails version 7.1\nRuby version 3.3\nDatabase password: fake1", "Rails version"},
		{checkLaravelDebug, bogusDebugProbePath, "<title>Whoops! No user with password=fake1</title>", "Whoops!"},
		{checkDjangoDebug, bogusDebugProbePath, "<title>DisallowedHost at /</title> postgres://bob:fake1@db/shop", "DisallowedHost"},
		{checkSymfonyDebug, bogusDebugProbePath, "<!-- An Exception Occurred: mysql://bob:fake1@db/shop symfony.com -->", "An Exception Occurred:"},
	} {
		t.Run(c.check.CheckID+c.path, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != c.path {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "text/plain")
				fmt.Fprint(w, c.body)
			}))
			defer srv.Close()
			res, err := c.check.Run(context.Background(), &scancore.ScanContext{
				TargetScheme: "http",
				TargetHost:   strings.TrimPrefix(srv.URL, "http://"),
				HTTP:         httpclient.New(httpclient.Config{}),
				Catalog:      cat,
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Findings) != 1 || res.Findings[0].Outcome != finding.OutcomeFail {
				t.Fatalf("want one failed finding, got %+v", res)
			}
			f := res.Findings[0]
			out, err := json.Marshal(f)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(out), "fake1") {
				t.Errorf("finding holds the secret: %s", out)
			}
			evidence := fmt.Sprintf("%v", f.Evidence)
			if !strings.Contains(evidence, c.keeps) {
				t.Errorf("preview is of no use without %q: %s", c.keeps, evidence)
			}
			if f.Fingerprint != "" {
				t.Errorf("fingerprint changed: %q", f.Fingerprint)
			}
		})
	}
}
