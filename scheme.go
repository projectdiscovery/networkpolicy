package networkpolicy

import (
	"regexp"
	"strings"
)

var DefaultSchemeAllowList = []string{
	"http",
	"https",
}

var schemePattern *regexp.Regexp

func init() {
	var err error
	schemePattern, err = regexp.Compile(`^[a-z0-9][a-z0-9+.-]*(://)?$`)
	if err != nil {
		panic(err)
	}
}

// normalizeScheme returns the scheme of a list entry as url.Parse reports it:
// lowercase and without the "://" suffix. Entries such as "https://" or "HTTP"
// are accepted; anything that is not a scheme is an error.
func normalizeScheme(scheme string) (string, bool) {
	scheme = strings.ToLower(scheme)
	if !schemePattern.MatchString(scheme) {
		return "", false
	}
	return strings.TrimSuffix(scheme, "://"), true
}
