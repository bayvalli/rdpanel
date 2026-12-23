// Package locale handles server-side languages for mail and OIDC pages.
// Each has a messages/<code>.json catalogue, a Locale entry in the OpenAPI
// contract and a UI translation. The UI can also ship languages on its own.
package locale

import (
	"slices"
	"strconv"
	"strings"
)

// Default is the language used when nothing else is known or supported.
const Default = "en"

// supported lists the ISO 639-1 codes, Default first. A code is what the API
// sends and what users.locale and mail.default_locale store.
var supported = []string{"en", "ru", "de", "zh", "ar", "es", "hu", "tr"}

// Supported returns every language code, Default first.
func Supported() []string { return slices.Clone(supported) }

// Valid reports whether code is a supported language code, exactly as the
// API sends it ("ru", not "ru-RU" or "RU").
func Valid(code string) bool { return slices.Contains(supported, code) }

// Normalize maps a language tag ("ru-RU", "DE", "de_AT") to its supported
// code, or "" when the language is not supported.
func Normalize(tag string) string {
	tag = strings.ToLower(strings.TrimSpace(tag))
	if i := strings.IndexAny(tag, "-_"); i > 0 {
		tag = tag[:i]
	}
	if Valid(tag) {
		return tag
	}
	return ""
}

// Match picks the supported language a browser prefers from an
// Accept-Language header ("de-AT,de;q=0.9,en;q=0.8"), honouring the q values,
// and returns Default when it lists none of them.
func Match(acceptLanguage string) string {
	best, weight := Default, 0.0
	for _, part := range strings.Split(acceptLanguage, ",") {
		tag, params, _ := strings.Cut(part, ";")
		q := 1.0
		if v, ok := strings.CutPrefix(strings.TrimSpace(params), "q="); ok {
			f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
			if err != nil {
				continue
			}
			q = f
		}
		// Strict comparison keeps the first choice on ties and skips q=0.
		if q > weight && q <= 1 {
			if code := Normalize(tag); code != "" {
				best, weight = code, q
			}
		}
	}
	return best
}
