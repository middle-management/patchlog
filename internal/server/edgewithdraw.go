package server

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/middle-management/patchlog/internal/edge"
)

// withdrawEdgeGrants is DELETE /edge-grants?prefix=… (§C.5.4):
// 204, no-store, with an expired Set-Cookie of the same name and
// attributes for each prefix named, and Clear-Site-Data: "cache" (v0.93). A browser sends the cookies only under
// their paths, never here, so the prefixes are those issuance returned.
// It needs no grant, since it only narrows; its preflight is allowed only
// for credentialed origins (internal/cors).
func (s *Server) withdrawEdgeGrants(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	prefixes, err := withdrawPrefixes(r.URL.RawQuery)
	if err != nil {
		writeErr(w, err)
		return
	}
	for _, p := range prefixes {
		http.SetCookie(w, s.cookies.Withdraw(p))
	}
	edge.ClearCache(w.Header())
	w.WriteHeader(http.StatusNoContent)
}

// withdrawPrefixes are the prefix parameters of DELETE /edge-grants, at
// least one: the only parameter it takes, and repeatable (§7, §C.5.4). Each
// has a shape issuance returns, /r/{ns}/{name}, /r/{ns}, /ns/{ns} or
// /ns/{ns}/view/{view} (§7.9); repeats are withdrawn once.
func withdrawPrefixes(raw string) ([]string, error) {
	q, err := url.ParseQuery(raw)
	if err != nil {
		return nil, badInput("malformed query string")
	}
	var out []string
	seen := map[string]bool{}
	for k, vs := range q {
		if k != "prefix" {
			return nil, badInput(fmt.Sprintf("unknown query parameter %q (§7)", k))
		}
		for _, p := range vs {
			if _, ok := edge.ParseCorePrefix(p); !ok {
				return nil, badInput(fmt.Sprintf("prefix %q isn't one issuance returns: /r/{ns}/{name}, /r/{ns}, /ns/{ns} or /ns/{ns}/view/{view} (§C.5.4, §7.9)", p))
			}
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	if len(out) == 0 {
		return nil, badInput("prefix is required (§C.5.4)")
	}
	return out, nil
}
