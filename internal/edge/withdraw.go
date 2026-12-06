package edge

import (
	"net/http"
	"time"
)

// ClearCache sets Clear-Site-Data: "cache" on a withdrawal's answer
// (§C.5.4, v0.93), so the browser also drops the responses it stored from
// that origin, private ones revalidated before reuse included (§9).
func ClearCache(h http.Header) { h.Set("Clear-Site-Data", `"cache"`) }

// Withdraw returns the Set-Cookie that removes prefix's edge grant from a
// browser (§C.5.4): Issue's name and attributes, empty
// and expired, so the browser drops the cookie it holds under them.
func (c *Cookies) Withdraw(prefix string) *http.Cookie {
	ck := c.Issue(Claims{Prefix: prefix}, time.Unix(0, 0))
	ck.Value, ck.Expires, ck.MaxAge = "", time.Unix(0, 0).UTC(), -1
	return ck
}
