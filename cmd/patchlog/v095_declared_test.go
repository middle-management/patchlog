package main

import "testing"

// Spec v0.95 §3.5, §G.1, §7 Transport, scenario 137: an http origin of a
// declared network isn't recordable, so no other deployment follows its
// purges: --follow-purges-from refuses one, as source.origin does.
func TestFollowPurgesFromDeclaredOrigin(t *testing.T) {
	for origin, ok := range map[string]bool{
		"http://cms.internal":   false,
		"http://10.0.0.5:8080":  false,
		"https://cms.example":   true,
		"http://localhost:8080": true,
	} {
		a := followPurgesArgs{FollowPurgesFrom: []string{origin}, FollowPurgesImporter: []string{origin + "=svc:importer"}}
		if _, err := a.options("https://hub.example"); (err == nil) != ok {
			t.Errorf("--follow-purges-from %s: %v", origin, err)
		}
	}
}
