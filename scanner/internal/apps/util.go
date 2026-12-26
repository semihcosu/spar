package apps

import (
	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/mask"
	"github.com/swiftmade/spar/scanner/internal/scancore"
)

// Shared helpers for app packs. Keeping these in one file makes the
// canonical implementation obvious and avoids per-pack reimplementation.

// maxBodySnippet is the byte ceiling for body-shape recognizers
// (looksLike*-style functions). One value, used everywhere — previously
// each pack picked 8/16/32/64 KB ad hoc with no documented rationale.
const maxBodySnippet = 16 * 1024

// bodyHead returns the first maxBodySnippet bytes of body as a string.
// All looksLike* helpers use this so they share a single, documented cap.
func bodyHead(body []byte) string {
	if len(body) > maxBodySnippet {
		body = body[:maxBodySnippet]
	}
	return string(body)
}

// probeHitsWithBodyPreview returns a PathProbe Extract that transforms the
// raw []ProbeHit into a slice of {Path, URL, Status, BodyPreview} entries
// and stores it under `Hits` in evidence. Most catalog templates render
// hits with that exact shape via `{{range .Hits}}…{{end}}`, so this
// covers the common Extract use case without each migrated check
// re-spelling the same anonymous struct.
func probeHitsWithBodyPreview(previewBytes int) scancore.ProbeExtractFunc {
	return func(hits []scancore.ProbeHit, ev finding.Evidence) {
		type rendered struct {
			Path        string
			URL         string
			Status      int
			BodyPreview string
		}
		out := make([]rendered, 0, len(hits))
		for _, h := range hits {
			out = append(out, rendered{
				Path:        h.Path,
				URL:         h.URL,
				Status:      h.Status,
				BodyPreview: previewBody(h.Body, previewBytes),
			})
		}
		ev["Hits"] = out
	}
}

// previewBody returns the first n characters of body on one line, with the
// values in it masked: a peek at what came back, for evidence. Findings are
// stored and shared, so nothing from a response goes into one unmasked.
func previewBody(body []byte, n int) string { return mask.Preview(body, n) }
