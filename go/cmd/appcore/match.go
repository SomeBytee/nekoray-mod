package main

import "strings"

// App entry matching, same semantics as the GUI app-routing lists
// (db/ConfigBuilder.cpp ParseAppEntries):
//   exe name  "chrome.exe"            (bare name; ".exe" appended if no dot)
//   exe path  "C:\Games\game.exe"     (absolute path with extension)
//   folder    "D:\Games\" (trailing slash), "folder:D:\Games", or an
//             absolute path whose last component has no extension
//             ("D:\Games") — matches everything under it, subfolders incl.
// Case-insensitive, '/' == '\', folder matching boundary-aware
// ("d:\games\" never matches "d:\games2\app.exe"), no wildcards.
// Disabled entries never match. Exclusions (excludeExePaths) use the
// same entry syntax and win over app entries.

type entryKind int

const (
	kindName entryKind = iota
	kindPath
	kindFolder
)

type appEntry struct {
	kind  entryKind
	value string // normalized: lowercase, backslashes; folders end with '\'
	raw   string
}

func normalizePath(p string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), "/", `\`))
}

func isAbsoluteWinPath(p string) bool {
	// p already normalized (backslashes, lowercase)
	if strings.HasPrefix(p, `\\`) { // UNC
		return true
	}
	return len(p) > 2 && p[1] == ':' && p[2] == '\\'
}

func parseEntry(raw string) (appEntry, bool) {
	line := strings.TrimSpace(raw)
	if len(line) > 2 && strings.HasPrefix(line, `"`) && strings.HasSuffix(line, `"`) {
		line = strings.TrimSpace(line[1 : len(line)-1])
	}
	if line == "" || strings.ContainsAny(line, "*?") {
		return appEntry{}, false // wildcards unsupported, same as GUI
	}
	explicitFolder := false
	if len(line) >= 7 && strings.EqualFold(line[:7], "folder:") {
		explicitFolder = true
		line = strings.TrimSpace(line[7:])
		if line == "" {
			return appEntry{}, false
		}
	}
	norm := normalizePath(line)
	if strings.Contains(norm, `\`) {
		last := norm[strings.LastIndex(norm, `\`)+1:]
		if explicitFolder || strings.HasSuffix(norm, `\`) || !strings.Contains(last, ".") {
			return appEntry{kindFolder, normalizeFolder(norm), raw}, true
		}
		return appEntry{kindPath, norm, raw}, true
	}
	// Bare name (also for "folder:chrome" — a bare name cannot be a folder).
	if !strings.Contains(norm, ".") {
		norm += ".exe"
	}
	return appEntry{kindName, norm, raw}, true
}

func normalizeFolder(p string) string {
	for len(p) > 1 && strings.HasSuffix(p, `\`) && !strings.HasSuffix(p, `:\`) {
		p = p[:len(p)-1]
	}
	if !strings.HasSuffix(p, `\`) {
		p += `\`
	}
	return p
}

type matcher struct {
	apps    []appEntry
	exclude []appEntry
}

func newMatcher(cfg *config) *matcher {
	m := &matcher{}
	for _, a := range cfg.Apps {
		if !a.Enabled {
			continue
		}
		if e, ok := parseEntry(a.Entry); ok {
			m.apps = append(m.apps, e)
		}
	}
	for _, x := range cfg.ExcludeExePaths {
		if e, ok := parseEntry(x); ok {
			m.exclude = append(m.exclude, e)
		}
	}
	return m
}

func entryMatches(e appEntry, normExePath, exeName string) bool {
	switch e.kind {
	case kindName:
		return exeName == e.value
	case kindPath:
		return normExePath == e.value
	case kindFolder:
		// e.value ends with '\', so prefix match is boundary-aware.
		return strings.HasPrefix(normExePath, e.value)
	}
	return false
}

// match reports whether exePath (full path of the owning process) is a
// selected app and not excluded. Empty exePath never matches (fail-open).
func (m *matcher) match(exePath string) bool {
	if exePath == "" {
		return false
	}
	norm := normalizePath(exePath)
	name := norm
	if i := strings.LastIndex(norm, `\`); i >= 0 {
		name = norm[i+1:]
	}
	for _, e := range m.exclude {
		if entryMatches(e, norm, name) {
			return false
		}
	}
	for _, e := range m.apps {
		if entryMatches(e, norm, name) {
			return true
		}
	}
	return false
}

// excluded reports whether exePath is on the exclusion list regardless
// of the app list (used for early direct decisions / logging).
func (m *matcher) excluded(exePath string) bool {
	if exePath == "" {
		return false
	}
	norm := normalizePath(exePath)
	name := norm
	if i := strings.LastIndex(norm, `\`); i >= 0 {
		name = norm[i+1:]
	}
	for _, e := range m.exclude {
		if entryMatches(e, norm, name) {
			return true
		}
	}
	return false
}
