package main

import (
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

// RoutesConfig is the editable subset of server.conf.
type RoutesConfig struct {
	PushRoutes   []string // "net mask" pushed to all clients
	ServerRoutes []string // "net mask" added on the server host
	DNS          []string // pushed dhcp-option DNS addresses
}

// GetRoutes parses the active route/push directives from server.conf.
func (m *Manager) GetRoutes() (RoutesConfig, error) {
	var rc RoutesConfig
	data, err := os.ReadFile(m.serverConf)
	if err != nil {
		return rc, err
	}
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
			continue // ignore commented examples
		}
		switch {
		case strings.HasPrefix(line, `push "route `):
			rc.PushRoutes = append(rc.PushRoutes, insideQuotedArgs(line, "route"))
		case strings.HasPrefix(line, `push "dhcp-option DNS `):
			rc.DNS = append(rc.DNS, lastField(insideQuoted(line)))
		case strings.HasPrefix(line, "route "):
			rc.ServerRoutes = append(rc.ServerRoutes, strings.TrimSpace(strings.TrimPrefix(line, "route ")))
		}
	}
	return rc, nil
}

// SaveRoutes validates and rewrites server.conf with the new route set,
// backing up the original. A service restart is required to take effect.
func (m *Manager) SaveRoutes(rc RoutesConfig) error {
	for _, r := range rc.PushRoutes {
		if err := validNetMask(r); err != nil {
			return fmt.Errorf("pushed route %q: %w", r, err)
		}
	}
	for _, r := range rc.ServerRoutes {
		if err := validNetMask(r); err != nil {
			return fmt.Errorf("server route %q: %w", r, err)
		}
	}
	for _, d := range rc.DNS {
		if net.ParseIP(d) == nil {
			return fmt.Errorf("DNS %q is not a valid IP", d)
		}
	}

	data, err := os.ReadFile(m.serverConf)
	if err != nil {
		return err
	}
	// backup
	ts := time.Now().Format("20060102-150405")
	if err := os.WriteFile(m.serverConf+".bak."+ts, data, 0o644); err != nil {
		return fmt.Errorf("backup: %w", err)
	}

	var kept []string
	inserted := false
	insert := func(out *[]string) {
		for _, r := range rc.ServerRoutes {
			*out = append(*out, "route "+r)
		}
		for _, r := range rc.PushRoutes {
			*out = append(*out, fmt.Sprintf(`push "route %s"`, r))
		}
		for _, d := range rc.DNS {
			*out = append(*out, fmt.Sprintf(`push "dhcp-option DNS %s"`, d))
		}
	}

	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		// drop existing active directives we manage
		if !strings.HasPrefix(line, ";") && !strings.HasPrefix(line, "#") {
			if strings.HasPrefix(line, `push "route `) ||
				strings.HasPrefix(line, `push "dhcp-option DNS `) ||
				(strings.HasPrefix(line, "route ") && !strings.HasPrefix(line, "route-")) {
				continue
			}
		}
		kept = append(kept, raw)
		// re-insert our managed block right after the `server ` line
		if !inserted && strings.HasPrefix(line, "server ") {
			insert(&kept)
			inserted = true
		}
	}
	if !inserted { // no server line found; append at end
		insert(&kept)
	}

	out := strings.Join(kept, "\n")
	return os.WriteFile(m.serverConf, []byte(out), 0o644)
}

// ---------- parse/validate helpers ----------

func insideQuoted(line string) string {
	i := strings.Index(line, `"`)
	j := strings.LastIndex(line, `"`)
	if i < 0 || j <= i {
		return ""
	}
	return line[i+1 : j]
}

// insideQuotedArgs returns the args after a keyword inside the quotes,
// e.g. push "route 10.0.0.0 255.0.0.0" with kw=route -> "10.0.0.0 255.0.0.0".
func insideQuotedArgs(line, kw string) string {
	q := insideQuoted(line)
	return strings.TrimSpace(strings.TrimPrefix(q, kw+" "))
}

func lastField(s string) string {
	f := strings.Fields(s)
	if len(f) == 0 {
		return ""
	}
	return f[len(f)-1]
}

// validNetMask checks a "network mask" pair.
func validNetMask(s string) error {
	f := strings.Fields(s)
	if len(f) != 2 {
		return fmt.Errorf("expected 'network netmask'")
	}
	if net.ParseIP(f[0]) == nil {
		return fmt.Errorf("invalid network %q", f[0])
	}
	mask := net.ParseIP(f[1])
	if mask == nil || mask.To4() == nil {
		return fmt.Errorf("invalid netmask %q", f[1])
	}
	return nil
}
