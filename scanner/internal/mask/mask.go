// Package mask takes the secrets out of what a site returned before any of it
// goes into a finding. Findings are stored, shown, and pasted into AI agents.
//
// Preview is the default and masks every value it recognizes as one, whatever
// its name: names are enough to know what to rotate. When in doubt, it masks.
package mask

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/swiftmade/spar/scanner/internal/leakpatterns"
)

const masked = "•••"

// maxInput is far more than any preview shows. Masking comes before cutting:
// half a secret, or one whose opening quote was cut off, is not recognizable.
const maxInput = 64 * 1024

// Preview returns the first n characters of body on one line, with the values
// of config files, code, JSON, YAML, TOML and logs masked.
func Preview(body []byte, n int) string { return preview(body, n, values) }

// Env is Preview for .env files, where everything but the names is masked.
func Env(body []byte, n int) string { return preview(body, n, env) }

// GitConfig is Preview for .git/config. It keeps the settings known to be harmless.
func GitConfig(body []byte, n int) string { return preview(body, n, gitConfig) }

// Schema is Preview for text whose values are the point and are not secret. It
// masks only what Text does.
func Schema(body []byte, n int) string { return preview(body, n, Text) }

func preview(body []byte, n int, f func(string) string) string {
	if len(body) > maxInput {
		body = body[:maxInput]
	}
	s := string(body)
	if strings.ContainsRune(s, 0) {
		return cut("(binary data)", n)
	}
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return ' '
		case r < 0x20:
			return -1
		}
		return r
	}, f(strings.ToValidUTF8(s, string(utf8.RuneError))))
	return cut(s, n)
}

func cut(s string, n int) string {
	for i := range s {
		if n == 0 {
			return s[:i]
		}
		n--
	}
	return s
}

var (
	rePEM = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----(?s:.*?)(?:-----END [A-Z0-9 ]*-----|\z)`)
	// Up to the last @, for passwords that hold one.
	reURLUser = regexp.MustCompile("(\\w[\\w+.-]*://)([^\\s\"'`<>]*)@")
	reAuth    = regexp.MustCompile(`(?i)\b(?:bearer|basic)[ \t]+[\w+/.=~-]{8,}`)
	// A telling name, and its value: a quoted one, else the rest of the line.
	reNamed = regexp.MustCompile(`(?i)([\w.$-]*(?:pass|pwd|secret|token|[a-z_.-]key\b|credential|cookie|session|salt|signature|authorization|extraheader|dsn\b|_auth|auth[-_])[\w.$-]*` +
		"[\"'`\\])]*[ \\t]*(?:=>|[=:>]|\\b(?:is|was)\\b)[ \\t]*)" +
		`(` + masked + `|"(?:\\.|[^"\\])*"?|'(?:\\.|[^'\\])*'?|[^\s{\[][^\r\n]*)`)
	reWord = regexp.MustCompile(`[A-Za-z0-9_+-]{20,}`)
	reHex  = regexp.MustCompile(`^[a-fA-F0-9]{32,}$`)
)

// Text masks what is recognizable as a secret anywhere: private keys, known
// kinds of tokens, credentials in URLs, and values with a telling name.
func Text(s string) string {
	s = rePEM.ReplaceAllString(s, masked)
	s = reURLUser.ReplaceAllStringFunc(s, func(m string) string {
		p := reURLUser.FindStringSubmatch(m)
		if p[2] == "git" {
			return m
		}
		return p[1] + masked + "@"
	})
	s = reAuth.ReplaceAllString(s, masked)
	for _, p := range leakpatterns.All {
		s = p.Regexp.ReplaceAllString(s, masked)
	}
	s = reNamed.ReplaceAllStringFunc(s, func(m string) string {
		p := reNamed.FindStringSubmatch(m)
		if q := p[2][:1]; q == `"` || q == `'` {
			return p[1] + q + masked + q
		}
		return p[1] + masked
	})
	return reWord.ReplaceAllStringFunc(s, func(w string) string {
		if random(w) {
			return masked
		}
		return w
	})
}

// random says whether a word looks generated rather than written.
func random(w string) bool {
	if reHex.MatchString(w) {
		return true
	}
	return len(w) >= 20 && strings.ContainsAny(w, "0123456789") &&
		strings.ToLower(w) != w && strings.ToUpper(w) != w
}

// Cookie masks the value in a Set-Cookie header.
func Cookie(header string) string {
	pair, attrs, more := strings.Cut(header, ";")
	name, value, ok := strings.Cut(pair, "=")
	switch {
	case !ok:
		pair = masked
	case value != "":
		pair = name + "=" + masked
	}
	if more {
		return pair + ";" + attrs
	}
	return pair
}

var (
	reCodeWord = regexp.MustCompile("[^\\s\"'`=:,;(){}\\[\\]<>]+")
	reName     = regexp.MustCompile(`^[A-Za-z_$][\w$-]{0,39}$`)
	reAssigns  = regexp.MustCompile("^[\"'`]?[ \\t]*[=:]")
	// The = at the end of base64, not one that assigns.
	rePadding = regexp.MustCompile("^=+[\"'`][,;)}\\]]")
)

// Nearby masks code from around a secret, which may start or end in the middle
// of another one. Only names that something is assigned to are kept.
func Nearby(code string) string {
	var out strings.Builder
	end := 0
	for _, at := range reCodeWord.FindAllStringIndex(code, -1) {
		word, after := code[at[0]:at[1]], code[at[1]:]
		if !reName.MatchString(word) || random(word) || !reAssigns.MatchString(after) || rePadding.MatchString(after) {
			word = masked
		}
		out.WriteString(code[end:at[0]] + word)
		end = at[1]
	}
	return out.String() + code[end:]
}

// eachLine replaces every line, and keeps the line breaks.
func eachLine(s string, f func(string) string) string {
	var out strings.Builder
	for {
		i := strings.IndexAny(s, "\r\n")
		if i < 0 {
			return out.String() + f(s)
		}
		out.WriteString(f(s[:i]) + s[i:i+1])
		s = s[i+1:]
	}
}

var reEnvLine = regexp.MustCompile(`^(\s*(?:#\s*)*(?:export\s+)?)([A-Za-z_][\w.-]*)(\s*[=:]\s*)(.*)$`)

func env(s string) string {
	// Set while in a value of several lines: whether it ends on this one.
	var ends func(line string) bool
	return eachLine(s, func(line string) string {
		if ends != nil {
			if ends(line) {
				ends = nil
			}
			if line == "" {
				return ""
			}
			return masked
		}
		if strings.TrimSpace(line) == "" {
			return line
		}
		p := reEnvLine.FindStringSubmatch(line)
		if p == nil || random(p[2]) {
			return masked
		}
		value := p[4]
		if value == "" {
			return line
		}
		if q := value[0]; strings.IndexByte("\"'`", q) >= 0 {
			if closing(value[1:], q) < 0 {
				ends = func(l string) bool { return closing(l, q) >= 0 }
			}
		} else if strings.Contains(value, "-----BEGIN") && !strings.Contains(value, "-----END") {
			ends = func(l string) bool { return strings.Contains(l, "-----END") }
		}
		return p[1] + p[2] + p[3] + masked
	})
}

// closing is where the quote q ends s, or -1.
func closing(s string, q byte) int {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case q:
			return i
		}
	}
	return -1
}

var (
	reGitSection = regexp.MustCompile(`^\s*\[[^\]]*\]\s*$`)
	reGitSetting = regexp.MustCompile(`^(\s*([A-Za-z][\w-]*)\s*=\s*)(.*)$`)
	gitHarmless  = map[string]bool{
		"repositoryformatversion": true, "filemode": true, "bare": true, "logallrefupdates": true,
		"ignorecase": true, "precomposeunicode": true, "symlinks": true, "autocrlf": true,
		"url": true, "pushurl": true, "insteadof": true, "pushinsteadof": true, "fetch": true, "push": true,
		"remote": true, "merge": true, "rebase": true, "active": true, "name": true, "email": true,
	}
)

func gitConfig(s string) string {
	return eachLine(s, func(line string) string {
		if strings.TrimSpace(line) == "" {
			return line
		}
		if reGitSection.MatchString(line) {
			return Text(line)
		}
		p := reGitSetting.FindStringSubmatch(line)
		switch {
		case p == nil:
			return masked
		case gitHarmless[strings.ToLower(p[2])]:
			return p[1] + Text(p[3])
		}
		return p[1] + masked
	})
}

var (
	// "key: value" and "- value", at the start of a line.
	reYAMLKey  = regexp.MustCompile(`^[ \t]*(?:- +)*[\w.$/-]+:(?:[ \t]+|\r?\n|$)`)
	reYAMLItem = regexp.MustCompile(`^[ \t]*(?:- +)+`)
	reDefine   = regexp.MustCompile(`(?i)\bdefine\(\s*$`)
	reKey      = regexp.MustCompile(`^[\w.$/\[\]-]{1,40}$`)
	reIsKey    = regexp.MustCompile(`^\s*(?::|=>)`)
	reColon    = regexp.MustCompile(`^\s*:\s*`)
	reEquals   = regexp.MustCompile(`^[=>]+[ \t]*`)
)

// values masks quoted strings, comments, and whatever follows =, => or a key's
// colon. It does not parse any one language; it knows what values look like in
// the ones that config files are written in.
func values(s string) string {
	s = rePEM.ReplaceAllString(s, masked)
	var out strings.Builder
	i := 0
	keep := func(n int) { out.WriteString(s[i : i+n]); i += n }
	drop := func(n int) { out.WriteString(masked); i += n }
	line := func() int { // what is left of this one
		if n := strings.IndexAny(s[i:], "\r\n"); n >= 0 {
			return n
		}
		return len(s) - i
	}
	// quoted or nested values are left to the loop
	plain := func() bool { return i < len(s) && !strings.ContainsRune("\"'`{[\r\n", rune(s[i])) }

	for i < len(s) {
		rest := s[i:]
		if i == 0 || s[i-1] == '\n' || s[i-1] == '\r' {
			lead := reYAMLKey.FindString(rest)
			if lead == "" {
				lead = reYAMLItem.FindString(rest)
			}
			if lead = strings.TrimRight(lead, "\r\n"); lead != "" {
				indent := len(lead) - len(strings.TrimLeft(lead, " \t-"))
				keep(len(lead))
				if plain() {
					drop(line() + continued(s[i+line():], indent))
				}
				continue
			}
		}
		spaced := i == 0 || strings.ContainsRune(" \t\r\n", rune(s[i-1]))
		switch c := s[i]; {
		case strings.HasPrefix(rest, "/*") && strings.Contains(rest[2:], "*/"):
			out.WriteString("/* ")
			drop(2 + strings.Index(rest[2:], "*/"))
			out.WriteString(" ")
			keep(2)
		case spaced && c == '#':
			out.WriteString("# ")
			drop(line())
		case spaced && strings.HasPrefix(rest, "//"):
			out.WriteString("// ")
			drop(line())
		case c == '=':
			keep(len(reEquals.FindString(rest)))
			if strings.HasPrefix(s[i:], "<<<") { // PHP's text of several lines
				drop(len(s) - i)
			} else if plain() {
				drop(line())
			}
		case strings.IndexByte("\"'`", c) >= 0 && (i == 0 || !wordChar(s[i-1])):
			quote := string(c)
			if triple := strings.Repeat(quote, 3); strings.HasPrefix(rest, triple) {
				quote = triple
			}
			n := closing(rest[len(quote):], c)
			if len(quote) == 3 {
				n = strings.Index(rest[3:], quote)
			}
			if n < 0 {
				keep(len(quote))
				drop(len(s) - i)
				break
			}
			after := rest[n+2*len(quote):]
			isKey := reIsKey.MatchString(after)
			if (isKey || reDefine.MatchString(s[max(0, i-20):i])) && reKey.MatchString(rest[len(quote):len(quote)+n]) || n == 0 {
				keep(n + 2*len(quote))
			} else {
				keep(len(quote))
				drop(n)
				keep(len(quote))
			}
			if colon := reColon.FindString(after); colon != "" {
				keep(len(colon))
				if plain() {
					if n := strings.IndexAny(s[i:], ",}]\r\n"); n >= 0 {
						drop(n)
					} else {
						drop(len(s) - i)
					}
				}
			}
		default:
			keep(1)
		}
	}
	return Text(out.String())
}

// continued is how much of s, which starts at a line break, belongs to a YAML
// value whose key is indented by this much: the lines indented further.
func continued(s string, indent int) int {
	n := 0
	for n < len(s) {
		text := strings.TrimLeft(s[n:], "\r\n")
		blank := len(s) - n - len(text)
		if len(text)-len(strings.TrimLeft(text, " \t")) <= indent {
			break
		}
		if end := strings.IndexAny(text, "\r\n"); end >= 0 {
			n += blank + end
		} else {
			return len(s)
		}
	}
	return n
}

func wordChar(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= utf8.RuneSelf
}
