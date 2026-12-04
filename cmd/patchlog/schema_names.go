package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/middle-management/patchlog/internal/jsonv"
	"github.com/middle-management/patchlog/internal/schemaimport"
)

// readNamesFile reads the --names map, {"path or URL": "resource name"},
// into schemaimport.Options.Names. http(s) and file URLs are kept; other
// keys are paths, relative ones against the map file's directory, turned
// into the URL the import fetches them by (schemaimport.SourceURL).
func readNamesFile(file string) (map[string]string, error) {
	if file == "" {
		return nil, nil
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	v, err := jsonv.Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s: not a JSON object", file)
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := map[string]string{}
	from := map[string]string{}
	for _, k := range keys {
		n, ok := m[k].(string)
		if !ok {
			return nil, fmt.Errorf("%s: the name for %q is not a string", file, k)
		}
		src := k
		if !strings.Contains(k, "://") && !filepath.IsAbs(k) {
			src = filepath.Join(filepath.Dir(file), k)
		}
		u, err := schemaimport.SourceURL(src)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		key := u.String()
		if prev, ok := out[key]; ok && prev != n {
			return nil, fmt.Errorf("%s: %q and %q are the same source, named %q and %q", file, from[key], k, prev, n)
		}
		out[key], from[key] = n, k
	}
	return out, nil
}
