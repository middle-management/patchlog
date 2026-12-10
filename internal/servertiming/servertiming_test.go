package servertiming

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"
	"time"
)

func TestHandler(t *testing.T) {
	h := Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for range 2 {
			end := Start(r.Context(), "db")
			time.Sleep(time.Millisecond)
			end()
		}
		Start(r.Context(), "validate")()
		w.WriteHeader(201)
		Start(r.Context(), "late")() // after the headers: not reported
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	got := rec.Header().Get("Server-Timing")
	want := regexp.MustCompile(`^db;dur=\d+\.\d{3};desc="2", validate;dur=\d+\.\d{3}, total;dur=\d+\.\d{3}$`)
	if rec.Code != 201 || !want.MatchString(got) {
		t.Fatalf("%d %q", rec.Code, got)
	}
}

func TestFlushAndWrite(t *testing.T) {
	for name, f := range map[string]func(w http.ResponseWriter){
		"flush": func(w http.ResponseWriter) { http.NewResponseController(w).Flush() },
		"write": func(w http.ResponseWriter) { w.Write([]byte("x")) },
	} {
		rec := httptest.NewRecorder()
		Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.(http.Flusher).Flush() // the writer keeps http.Flusher
			f(w)
		})).ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
		if !regexp.MustCompile(`^total;dur=`).MatchString(rec.Header().Get("Server-Timing")) {
			t.Errorf("%s: %q", name, rec.Header().Get("Server-Timing"))
		}
	}
}

func TestOff(t *testing.T) {
	if From(t.Context()) != nil {
		t.Fatal("timings without the handler")
	}
	Start(t.Context(), "db")() // no-op
	(*Timings)(nil).Add("db", time.Second)
}
