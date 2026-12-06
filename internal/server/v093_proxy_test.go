package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

type captureRT struct{ h http.Header }

func (c *captureRT) RoundTrip(r *http.Request) (*http.Response, error) {
	c.h = r.Header.Clone()
	return nil, errors.New("captured")
}

// v0.93 §7 Transport: the playground's service proxies pass a grant on
// only over https, or plain http to loopback.
func TestV093ServiceProxyCredentials(t *testing.T) {
	for target, kept := range map[string]bool{"http://index.example:8081": false, "http://127.0.0.1:8081": true, "https://index.example": true} {
		s := serviceProxy{prefix: IndexProxyPrefix, name: "index"}
		rp, err := s.reverse(target)
		if err != nil {
			t.Fatal(err)
		}
		rt := &captureRT{}
		rp.Transport = rt
		rp.ErrorHandler = func(http.ResponseWriter, *http.Request, error) {}
		r := httptest.NewRequest("GET", IndexProxyPrefix+"demo?q=x", nil)
		r.Header.Set("Authorization", "Bearer t")
		rp.ServeHTTP(httptest.NewRecorder(), r)
		if (rt.h.Get("Authorization") != "") != kept {
			t.Errorf("%s: Authorization kept %v, want %v", target, rt.h.Get("Authorization") != "", kept)
		}
	}
}
