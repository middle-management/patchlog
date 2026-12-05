package server

import (
	"errors"
	"net/http"
	"time"

	"github.com/middle-management/patchlog/internal/core"
	"github.com/middle-management/patchlog/internal/schema"
	"github.com/middle-management/patchlog/internal/seal"
)

// Resource reads (§7.1).

func (s *Server) resourceHead(w http.ResponseWriter, r *http.Request) {
	ns, name := r.PathValue("ns"), r.PathValue("name")
	if err := validNames(ns, name); err != nil {
		writeErr(w, err)
		return
	}
	h, err := s.e.ResourceHead(r.Context(), ns, name, creds(r))
	if err != nil {
		if s.writeErrShort(w, r, err, resTags(ns, name)...) {
			return
		}
		writeErr(w, err)
		return
	}
	if h.State == core.Live {
		s.cache(w, r, ccHead, h.Public, resTags(ns, name)...)
		w.Header().Set("ETag", quote(h.Head))
		w.Header().Set("Location", "/r/"+ns+"/"+name+"/rev/"+h.Head)
		w.WriteHeader(302)
		return
	}
	s.headGone(w, r, ns, name, h)
}

// headGone answers a head pointer that isn't live (§7.1): never existed
// (short), purged (long), or tombstoned, with successor where the engine
// read one (§8.1: a moved resource, outside sealed and e2e namespaces);
// each with the resource's tags (§9).
func (s *Server) headGone(w http.ResponseWriter, r *http.Request, ns, name string, h *core.Head) {
	switch h.State {
	case core.NotFound:
		s.cache(w, r, ccShort, h.Public, resTags(ns, name)...)
		writeJSON(w, 404, map[string]any{"code": "not_found"})
	case core.Purged:
		s.cache(w, r, ccLong, h.Public, resTags(ns, name)...)
		writeJSON(w, 410, map[string]any{"code": "gone"})
	case core.Tombstoned:
		s.cache(w, r, ccHead, h.Public, resTags(ns, name)...)
		w.Header().Set("ETag", quote(h.Head))
		body := map[string]any{"code": "gone", "tombstone": h.Head, "last": h.Last}
		if h.Successor != "" {
			body["successor"] = h.Successor
		}
		writeJSON(w, 410, body)
	}
}

// resourceRaw is GET /r/{ns}/{name}/raw and …/rev/{id}/raw (§7.1, §7.8):
// for a raw document, a 302 to the blob its root references, so a file
// stored as a blob has a URL of its own; a document that isn't raw is 404
// not_found. Both are cached as the document URL they stand for, a head
// pointer or immutable, with its tags, as is a sealed or e2e namespace's
// 404 not_offered (a level is never lowered). Every other answer is the
// document URL's: an unknown id or head, a purge, a prune, a tombstone id
// and a tombstoned head (with successor, §8.1). The Location is the
// serving namespace's, so a branch reads its base's blob through.
func (s *Server) resourceRaw(w http.ResponseWriter, r *http.Request) {
	ns, name, id := r.PathValue("ns"), r.PathValue("name"), r.PathValue("id")
	if err := validNames(ns, name); err != nil {
		writeErr(w, err)
		return
	}
	class := ccHead
	if id != "" {
		class = ccImmutable
	}
	raw, err := s.e.ResourceRaw(r.Context(), ns, name, id, creds(r))
	if err != nil {
		if s.writeFilteredRedirect(w, err, "", nil) {
			return
		}
		var ae *core.Error
		if errors.As(err, &ae) && ae.Status == 404 && ae.Body["code"] == "not_offered" && ae.Public != nil {
			s.cache(w, r, class, *ae.Public, resTags(ns, name)...)
			writeJSON(w, 404, ae.Body)
			return
		}
		if s.writeErrShort(w, r, err, resTags(ns, name)...) {
			return
		}
		writeErr(w, err)
		return
	}
	if raw.Rev == nil {
		s.headGone(w, r, ns, name, raw.Head)
		return
	}
	if raw.Rev.Status != 200 {
		// The head moved on, or the document went, since it was read.
		rid := id
		if rid == "" {
			rid = raw.Head.Head
		}
		s.revGone(w, r, ns, name, rid, raw.Rev)
		return
	}
	s.cache(w, r, class, raw.Rev.Public, resTags(ns, name)...)
	if id == "" {
		w.Header().Set("ETag", quote(raw.Head.Head))
	} else {
		w.Header().Set("ETag", quote(id))
		w.Header().Set("X-Revision", id)
	}
	if raw.Blob == "" {
		writeJSON(w, 404, map[string]any{"code": "not_found", "message": "not a raw document (§7.8)"})
		return
	}
	loc := "/r/" + ns + "/" + name + "/blob/" + raw.Blob
	if viewedOf(r) != nil {
		// Under the view, as the blob is read there (§7.9 Content).
		loc = "/ns/" + ns + "/view/" + r.PathValue("view") + loc
	}
	w.Header().Set("Location", loc)
	w.WriteHeader(302)
}

func (s *Server) resourceRev(w http.ResponseWriter, r *http.Request) {
	ns, name, id := r.PathValue("ns"), r.PathValue("name"), r.PathValue("id")
	if err := validNames(ns, name); err != nil {
		writeErr(w, err)
		return
	}
	rev, err := s.e.ResourceRev(r.Context(), ns, name, id, creds(r))
	if err != nil {
		if s.writeFilteredRedirect(w, err, "", nil) {
			return
		}
		if s.writeErrShort(w, r, err, resTags(ns, name)...) {
			return
		}
		writeErr(w, err)
		return
	}
	switch {
	case rev.Snapshot:
		// An e2e prune's sealed snapshot (§7.1, §8.6), served at the
		// horizon or, at a tombstone horizon, at its parent, and never as
		// a log entry: immutable, as it stays stored until a later prune
		// or a purge makes the revision 410 for good. Ciphertext only, the
		// same for every reader (§9).
		s.cacheCiphertext(w, r, ccImmutable, rev.Public, resTags(ns, name)...)
		w.Header().Set("ETag", quote(id))
		w.Header().Set("X-Revision", id)
		if s.notModified(r, quote(id), rev) {
			w.WriteHeader(304)
			return
		}
		s.revMeta(w, rev)
		w.Header().Set("Content-Type", seal.ContentType)
		w.WriteHeader(200)
		if r.Method != http.MethodHead {
			w.Write([]byte(rev.JWE))
		}
	case rev.Code == "not_offered":
		// Any other e2e revision that would be 200: the server never folds
		// (§7.1). The body names where the reader folds the log from;
		// short, as the next prune moves the horizon (§9).
		s.cache(w, r, ccShort, rev.Public, resTags(ns, name)...)
		body := map[string]any{"code": "not_offered", "message": "the server never folds an end-to-end resource: fold its log from last, else horizon, else genesis (§7.1)"}
		if rev.Horizon != "" {
			body["horizon"] = rev.Horizon
		}
		if rev.Last != "" {
			body["last"] = rev.Last
		}
		writeJSON(w, 404, body)
	case rev.Status == 200:
		switch {
		case rev.Referrer:
			referrerCache(w)
		case rev.JWE != "":
			// A sealed document, the same JWE for every reader (§9).
			s.cacheCiphertext(w, r, ccImmutable, rev.Public, resTags(ns, name)...)
		default:
			s.cache(w, r, ccImmutable, rev.Public, resTags(ns, name)...)
		}
		// A sealed document's tag names its epoch (§E.2.2); an e2e
		// snapshot's (above) and a head pointer's don't.
		tag := quote(id)
		if rev.JWE != "" {
			tag = sealedTag(id, rev.JWE)
		}
		w.Header().Set("ETag", tag)
		w.Header().Set("X-Revision", id)
		if rev.SchemaRules != "" {
			// The rules marker of a schema revision (§6.1), immutable as
			// the revision is: a client compiles it as
			// this server does.
			w.Header().Set(schema.RulesHeader, rev.SchemaRules)
		}
		if s.notModified(r, tag, rev) {
			w.WriteHeader(304)
			return
		}
		body, ct := rev.Doc, "application/json"
		if rev.JWE != "" {
			body, ct = []byte(rev.JWE), seal.ContentType
		}
		s.revMeta(w, rev)
		w.Header().Set("Content-Type", ct)
		w.WriteHeader(200)
		if r.Method != http.MethodHead {
			w.Write(body)
		}
	default:
		s.revGone(w, r, ns, name, id, rev)
	}
}

// revGone answers a revision URL without a document (§7.1): an unknown
// id (short), a pruned revision, a tombstone id (immutable) or a purge
// (long), each with the resource's tags (§9).
func (s *Server) revGone(w http.ResponseWriter, r *http.Request, ns, name, id string, rev *core.Rev) {
	switch {
	case rev.Status == 404:
		s.cache(w, r, ccShort, rev.Public, resTags(ns, name)...)
		writeJSON(w, 404, map[string]any{"code": "not_found"})
	case rev.Code == "pruned":
		s.cache(w, r, ccPruned, rev.Public, resTags(ns, name)...)
		writeJSON(w, 410, prunedBody(rev.Horizon, rev.Archive))
	case rev.Code == "tombstone":
		// A tombstone id is immutable (§7.1), and its 410 names it and
		// last, its parent, as a tombstoned head's does: a pruner learns the
		// parent here (§E.3.1).
		s.cache(w, r, ccImmutable, rev.Public, resTags(ns, name)...)
		w.Header().Set("ETag", quote(id))
		body := map[string]any{"code": "gone", "tombstone": id}
		if rev.Last != "" {
			body["last"] = rev.Last
		}
		writeJSON(w, 410, body)
	default:
		// A purge is "long".
		s.cache(w, r, ccLong, rev.Public, resTags(ns, name)...)
		writeJSON(w, 410, map[string]any{"code": "gone"})
	}
}

// revMeta sets a revision's 200 headers outside sealed and e2e namespaces
// (§7.1), where the engine sets Created and Digest: Last-Modified
// (lastModified), and Repr-Digest (RFC 9530), the sha-256 of the canonical
// document served, which no content coding changes (none is applied).
// Sealed and e2e reads carry neither (§E.2.2), the e2e keyring included.
func (s *Server) revMeta(w http.ResponseWriter, rev *core.Rev) {
	if lm, ok := s.lastModified(rev); ok {
		w.Header().Set("Last-Modified", lm.Format(http.TimeFormat))
	}
	if rev.JWE == "" && len(rev.Digest) > 0 {
		w.Header().Set("Repr-Digest", core.ReprDigest(rev.Digest))
	}
}

// lastModified is a revision's Last-Modified: its created time to the
// second, which never changes, but never later than now (RFC 9110
// §8.8.2.1). Created times come from the writing instance's clock,
// unchecked.
func (s *Server) lastModified(rev *core.Rev) (time.Time, bool) {
	if rev.Created.IsZero() {
		return time.Time{}, false
	}
	lm, now := rev.Created.UTC().Truncate(time.Second), s.e.Now().UTC().Truncate(time.Second)
	if lm.After(now) {
		lm = now
	}
	return lm, true
}

// notModified tells whether a revision's answer is a 304: If-None-Match
// names its tag (an immutable ETag, "{id}.{e}" when sealed), or, without
// If-None-Match, a 200's Last-Modified is no later than If-Modified-Since
// (§7.1, RFC 9110 §13.1.3, §13.2.2). Either is exact: a revision never
// changes. Where no Last-Modified is sent (sealed and e2e namespaces)
// If-Modified-Since is ignored, so 304s can't be probed for the created
// time the level hides.
func (s *Server) notModified(r *http.Request, tag string, rev *core.Rev) bool {
	if inm := r.Header.Get("If-None-Match"); inm != "" {
		return inmMatches(inm, tag)
	}
	ims := r.Header.Values("If-Modified-Since")
	if rev.Status != 200 || len(ims) != 1 {
		return false
	}
	since, err := http.ParseTime(ims[0])
	lm, ok := s.lastModified(rev)
	return err == nil && ok && !lm.After(since)
}

func (s *Server) resourceRevLog(w http.ResponseWriter, r *http.Request) {
	ns, name, id := r.PathValue("ns"), r.PathValue("name"), r.PathValue("id")
	if err := validNames(ns, name); err != nil {
		writeErr(w, err)
		return
	}
	lg, err := s.e.ResourceLog(r.Context(), ns, name, id, r.URL.Query().Get("since"), s.e.Limits().LogPageSize, creds(r))
	if err != nil {
		if s.writeErrShort(w, r, err, resTags(ns, name)...) {
			return
		}
		writeErr(w, err)
		return
	}
	s.writeLog(w, r, lg, ns, resTags(ns, name))
}
