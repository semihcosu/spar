package mask

import (
	"encoding/base64"
	"strings"
	"testing"
	"unicode/utf8"
)

// Obviously fake, and put together here so that no scanner takes them for real ones.
var (
	fakeToken = "gh" + "p_" + strings.Repeat("Fake0", 8)
	pemBegin  = "-----BEGIN RSA PRIVATE" + " KEY-----"
	pemEnd    = "-----END RSA PRIVATE" + " KEY-----"
)

type maskCase struct {
	name, in, want string
}

func run(t *testing.T, f func([]byte, int) string, cases []maskCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := f([]byte(c.in), 1000); got != c.want {
				t.Errorf("\n in: %q\ngot: %q\nwant: %q", c.in, got, c.want)
			}
		})
	}
}

func TestEnv(t *testing.T) {
	run(t, Env, []maskCase{
		{"plain values", "APP_NAME=shop\nDB_PASSWORD=fake1", "APP_NAME=••• DB_PASSWORD=•••"},
		{"empty values stay empty", "DB_PASSWORD=\nA=x", "DB_PASSWORD= A=•••"},
		{"CRLF", "A=fake1\r\nB=fake2\r\n", "A=•••  B=•••  "},
		{"CR only", "A=fake1\rB=fake2", "A=••• B=•••"},
		{"quotes, with what follows them", "A=\"fake 1\" # fake2\nB='fake#3'fake4\nC=`fake5`", "A=••• B=••• C=•••"},
		{"an escaped quote does not end the value", "A=\"fa\\\"\nKE=x\"\nB=1", "A=••• ••• B=•••"},
		{"export", "export A=fake1\n  export  B = fake2", "export A=•••   export  B = •••"},
		{"yaml style", "A: fake1", "A: •••"},
		{"lower case and dots", "db.password=fake1", "db.password=•••"},
		{"commented-out secrets", "# DB_PASSWORD=fake1\n#A=fake2\n# the old one was fake3", "# DB_PASSWORD=••• #A=••• •••"},
		{"a quoted value over several lines", "A=\"fake1\nfake2=fake3\nfake4\"\nB=fake5", "A=••• ••• ••• B=•••"},
		{"an unquoted private key", "KEY=" + pemBegin + "\nFakeFake\nFakeQAB=\n" + pemEnd + "\nB=fake1", "KEY=••• ••• ••• ••• B=•••"},
		{"a quoted private key", "KEY=\"" + pemBegin + "\nFakeQAB=\n" + pemEnd + "\"\nB=fake1", "KEY=••• ••• ••• B=•••"},
		{"a private key cut off by the size limit", "KEY=\"" + pemBegin + "\nFakeQAB=\nFake", "KEY=••• ••• •••"},
		{"lines that are not assignments", "A=1\nfake1\n", "A=••• ••• "},
		{"a base64 line is not a key", "A=1\nFakeFake0FakeFake1Fake=", "A=••• •••"},
	})
}

func TestGitConfig(t *testing.T) {
	run(t, GitConfig, []maskCase{
		{
			"keeps the structure",
			"[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote \"origin\"]\n\turl = https://git.example.com/acme/shop.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*",
			"[core]  repositoryformatversion = 0  bare = false [remote \"origin\"]  url = https://git.example.com/acme/shop.git  fetch = +refs/heads/*:refs/remotes/origin/*",
		},
		{"user and token", "url = https://bot:" + fakeToken + "@git.example.com/a.git", "url = https://•••@git.example.com/a.git"},
		{"token alone", "url = https://fake1@git.example.com/a.git", "url = https://•••@git.example.com/a.git"},
		{"a password with @ and /", "url = https://bot:fa@ke/1@git.example.com/a.git", "url = https://•••@git.example.com/a.git"},
		{"a token in the query", "url = https://git.example.com/a.git?private_token=fake1", "url = https://git.example.com/a.git?private_token=•••"},
		{"ssh users are not secret", "url = ssh://git@git.example.com/a.git\nurl = git@git.example.com:a.git", "url = ssh://git@git.example.com/a.git url = git@git.example.com:a.git"},
		{"extraheader", "[http \"https://git.example.com/\"]\n\textraheader = AUTHORIZATION: basic ZmFrZTE=", "[http \"https://git.example.com/\"]  extraheader = •••"},
		{"credentials in a section name", "[url \"https://bot:fake1@git.example.com/\"]\n\tinsteadOf = https://git.example.com/", "[url \"https://•••@git.example.com/\"]  insteadOf = https://git.example.com/"},
		{"settings it does not know", "helper = \"!echo fake1\"\ntoken = fake2\nsmtppass=fake3", "helper = ••• token = ••• smtppass=•••"},
		{"comments and continued lines", "# pw fake1\n; fake2\nurl = a\\\nfake3", "••• ••• url = a\\ •••"},
		{"a setting next to its section", "[github] oauth = fake1", "•••"},
		{"CRLF", "bare = false\r\ntoken = fake1\r\n", "bare = false  token = •••  "},
	})
}

func TestPreview(t *testing.T) {
	run(t, Preview, []maskCase{
		{"wp-config", "<?php\n/** DB password: fake1 */\ndefine( 'DB_PASSWORD', 'fa\\'ke#2' ); // was fake3\ndefine(\"AUTH_KEY\", \"it's fake4\");\n$table_prefix = 'fk_';", "<?php /* ••• */ define( 'DB_PASSWORD', '•••' ); // ••• define(\"AUTH_KEY\", \"•••\"); $table_prefix = '•••';"},
		{"joomla", "public $password = 'fake1';\npublic $debug = 0;", "public $password = '•••'; public $debug = •••"},
		{"php array", "'password' => 'fake1', 'port' => 3306", "'password' => '•••', 'port' => •••"},
		{"heredoc", "$key = <<<EOT\nfake1\nEOT;\n", "$key = •••"},
		{"json", `{"activeProfiles":["prod"],"p":{"db.password":{"value":"fake1"},"pin": 1234,"on":true}}`, `{"activeProfiles":["•••"],"p":{"db.password":{"value":"•••"},"pin": •••,"on":•••}}`},
		{"a json value that looks like the start of an object", `{"a":"{\"b\":\"fake1\"}"}`, `{"a":"•••"}`},
		{"tokens as json keys", `{"fcm":{"` + strings.Repeat("Fake0", 12) + `":true}}`, `{"fcm":{"•••":•••}}`},
		{"a json string cut off", `{"a":"fake1`, `{"a":"•••`},
		{"yaml", "services:\n  - type: web\n    envVars:\n      - key: STRIPE_KEY\n        value: fake1 # fake2\n      - fake3", "services:   - type: •••     envVars:       - key: •••         value: •••       - •••"},
		{"yaml block", "a:\n  value: |\n    fake1\n    fake2\n  b: fake3", "a:   value: •••   b: •••"},
		{"toml", "[build.environment]\n  API_KEY = \"fake1\"\n  B = \"\"\"fa\"ke2\"\"\"\n  C = '''\nfake3'''", "[build.environment]   API_KEY = \"•••\"   B = \"\"\"•••\"\"\"   C = '''•••'''"},
		{"netlify headers", "/admin/*\n  Basic-Auth: bob:fake1\n  X-Frame-Options: DENY", "/admin/*   Basic-Auth: •••   X-Frame-Options: •••"},
		{"netlify redirects", "/old /new 301\n/api/* https://u:fake1@api.example.com/:splat 200", "/old /new 301 /api/* https://•••@api.example.com/:splat 200"},
		{"php log", "[12-Jan-2026 14:01:42 UTC] PHP Warning:  Undefined variable $x in /var/www/a.php on line 3\n[12-Jan-2026 14:01:43 UTC] login bob password: fake1 fake2\nSELECT * FROM t WHERE pass = 'fake3'\n[user_pass] => fake4\nstring(5) \"fake5\"\n#0 /a.php(3): login('fake6')", "[12-Jan-2026 14:01:42 UTC] PHP Warning:  Undefined variable $x in /var/www/a.php on line 3 [12-Jan-2026 14:01:43 UTC] login bob password: ••• SELECT * FROM t WHERE pass = '•••' [user_pass] => ••• string(5) \"•••\" # •••"},
		{"html", "<!DOCTYPE html><html lang=\"en\"><title>You're on Page not found at /x</title>", "<!DOCTYPE html><html lang=\"•••\"><title>You're on Page not found at /x</title>"},
		{"plain text", "XML-RPC server accepts POST requests only.", "XML-RPC server accepts POST requests only."},
		{"version", "Magento/2.4.6 (Community)", "Magento/2.4.6 (Community)"},
		{"known tokens in prose", "leaked " + fakeToken + " here", "leaked ••• here"},
		{"private key in prose", "x " + pemBegin + "\nFake\n" + pemEnd + " y", "x ••• y"},
		{"private key cut off", "x " + pemBegin + "\nFake\nFake", "x •••"},
		{"binary", "b0VIM 8.0\x00\x00bob\x00fake1", "(binary data)"},
	})
}

func TestText(t *testing.T) {
	run(t, func(b []byte, n int) string { return Text(string(b)) }, []maskCase{
		{"keeps ordinary values", `{"name":"Query","kind":"OBJECT","n":3}`, `{"name":"Query","kind":"OBJECT","n":3}`},
		{"values with a telling name", `{"password":"fake1","name":"x"}`, `{"password":"•••","name":"x"}`},
		{"url", "http://cam:fake1@cam.example.com/live?token=fake2", "http://•••@cam.example.com/live?token=•••"},
		{"bearer", "sent Bearer ZmFrZTE= to it", "sent ••• to it"},
		{"basic credentials", "Basic " + base64.StdEncoding.EncodeToString([]byte("bob:fake1")), "•••"},
	})
}

func TestCookie(t *testing.T) {
	for in, want := range map[string]string{
		"sid=fake1; Path=/; HttpOnly": "sid=•••; Path=/; HttpOnly",
		"sid=fa=ke1":                  "sid=•••",
		"sid=":                        "sid=",
		"fake1":                       "•••",
	} {
		if got := Cookie(in); got != want {
			t.Errorf("Cookie(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNearby(t *testing.T) {
	for in, want := range map[string]string{
		`{apiKey:"fake1",secret:"`:            `{apiKey:"•••",secret:"`,
		`fake1",foo.bar("fake2",x)`:           `•••",•••("•••",•••)`,
		`KEY="";t="FakeFake="},n=`:            `KEY="";t="•••="},n=`,
		"\\nMIIFake+Fake/Fake\\nFake":         "•••",
		`https://bob:fake1@db.example.com/x"`: `https:•••:•••"`,
	} {
		if got := Nearby(in); got != want {
			t.Errorf("Nearby(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}

// Masking comes before cutting, whatever the length.
func TestCutsAfterMasking(t *testing.T) {
	env := []byte("APP=x\nDB_PASSWORD=\"fake1 fake1 fake1\"\nTOKEN=fake1fake1\n")
	wp := []byte("define('DB_PASSWORD', 'fake1 fake1 fake1');\n$x = \"fake1\";")
	for n := range 80 {
		for _, got := range []string{Env(env, n), Preview(wp, n), GitConfig([]byte("url = https://u:fake1@x.example.com/"), n)} {
			if strings.Contains(got, "fak") {
				t.Fatalf("n=%d leaks: %q", n, got)
			}
			if !utf8.ValidString(got) || utf8.RuneCountInString(got) > n {
				t.Fatalf("n=%d: bad cut %q", n, got)
			}
		}
	}
}
