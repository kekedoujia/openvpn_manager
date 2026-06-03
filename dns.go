package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"
)

// DNSRoute is one global domain->IP override, optionally routed via a client.
type DNSRoute struct {
	Domain    string `json:"domain"`
	IP        string `json:"ip"`
	ViaClient string `json:"via_client,omitempty"` // optional: iroute IP/32 behind this client
}

// DNSManager wires a BIND resolver: RPZ overrides + the persisted route list.
type DNSManager struct {
	options   string // named.conf.options
	local     string // named.conf.local
	zoneName  string // RPZ zone name
	zoneFile  string // RPZ zone file
	statePath string // dnsroutes.json
}

const (
	rpzBegin = "# >>> openvpnmgr rpz >>>"
	rpzEnd   = "# <<< openvpnmgr rpz <<<"
)

func NewDNSManager(options, local, zoneFile, statePath string) *DNSManager {
	return &DNSManager{
		options:   options,
		local:     local,
		zoneName:  "rpz.openvpnmgr",
		zoneFile:  zoneFile,
		statePath: statePath,
	}
}

// ---------- server detection ----------

// DNSInfo describes the detected resolver.
type DNSInfo struct {
	Installed bool
	Running   bool
	Kind      string // e.g. "BIND"
	Version   string
}

func (d *DNSManager) Info() DNSInfo {
	out := DNSInfo{}
	if v, err := exec.Command("named", "-v").Output(); err == nil {
		out.Installed = true
		out.Kind = "BIND"
		out.Version = strings.TrimSpace(string(v))
	} else if _, err := exec.LookPath("named"); err == nil {
		out.Installed, out.Kind = true, "BIND"
	}
	if a, _ := exec.Command("systemctl", "is-active", "named").Output(); strings.TrimSpace(string(a)) == "active" {
		out.Running = true
	} else if a, _ := exec.Command("systemctl", "is-active", "bind9").Output(); strings.TrimSpace(string(a)) == "active" {
		out.Running = true
	}
	return out
}

// ---------- RPZ overrides wiring ----------

// OverridesEnabled reports whether the RPZ policy + zone are wired into BIND.
func (d *DNSManager) OverridesEnabled() bool {
	o, err := os.ReadFile(d.options)
	if err != nil || !strings.Contains(string(o), rpzBegin) {
		return false
	}
	l, err := os.ReadFile(d.local)
	if err != nil || !strings.Contains(string(l), rpzBegin) {
		return false
	}
	return fileExists(d.zoneFile)
}

// EnableOverrides wires the RPZ response-policy + zone into BIND, validates with
// named-checkconf and rolls back on any failure.
func (d *DNSManager) EnableOverrides() error {
	if d.OverridesEnabled() {
		return nil
	}
	optOrig, err := os.ReadFile(d.options)
	if err != nil {
		return fmt.Errorf("read %s: %w", d.options, err)
	}
	localOrig, err := os.ReadFile(d.local)
	if err != nil {
		localOrig = []byte{}
	}

	// insert response-policy just inside the options { } block
	opt := string(optOrig)
	idx := strings.Index(opt, "options {")
	if idx < 0 {
		idx = strings.Index(opt, "options{")
	}
	if idx < 0 {
		return fmt.Errorf("could not find options { } block in %s", d.options)
	}
	nl := strings.IndexByte(opt[idx:], '\n')
	if nl < 0 {
		return fmt.Errorf("malformed options block")
	}
	insertAt := idx + nl + 1
	policy := "\t" + rpzBegin + "\n" +
		"\tresponse-policy { zone \"" + d.zoneName + "\"; } break-dnssec yes qname-wait-recurse no min-update-interval 0;\n" +
		"\t" + rpzEnd + "\n"
	newOpt := opt[:insertAt] + policy + opt[insertAt:]

	zoneDecl := "\n" + rpzBegin + "\n" +
		"zone \"" + d.zoneName + "\" {\n" +
		"\ttype master;\n" +
		"\tfile \"" + d.zoneFile + "\";\n" +
		"\tallow-query { none; };\n" +
		"};\n" + rpzEnd + "\n"
	newLocal := string(localOrig) + zoneDecl

	if err := d.writeZone(nil); err != nil {
		return err
	}
	if err := os.WriteFile(d.options, []byte(newOpt), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(d.local, []byte(newLocal), 0o644); err != nil {
		os.WriteFile(d.options, optOrig, 0o644)
		return err
	}
	if err := d.checkAndReload(); err != nil {
		// rollback
		os.WriteFile(d.options, optOrig, 0o644)
		os.WriteFile(d.local, localOrig, 0o644)
		os.Remove(d.zoneFile)
		d.reconfig()
		return fmt.Errorf("BIND rejected the config (rolled back): %w", err)
	}
	return nil
}

// DisableOverrides removes the RPZ wiring and reloads BIND.
func (d *DNSManager) DisableOverrides() error {
	if o, err := os.ReadFile(d.options); err == nil {
		os.WriteFile(d.options, []byte(stripBlock(string(o))), 0o644)
	}
	if l, err := os.ReadFile(d.local); err == nil {
		os.WriteFile(d.local, []byte(stripBlock(string(l))), 0o644)
	}
	os.Remove(d.zoneFile)
	return d.reconfig()
}

// stripBlock removes a marked openvpnmgr block (and its trailing blank lines).
func stripBlock(s string) string {
	for {
		b := strings.Index(s, rpzBegin)
		if b < 0 {
			break
		}
		e := strings.Index(s, rpzEnd)
		if e < 0 || e < b {
			break
		}
		e += len(rpzEnd)
		// also swallow one trailing newline
		if e < len(s) && s[e] == '\n' {
			e++
		}
		// and a leading tab/space on the begin line
		lineStart := strings.LastIndexByte(s[:b], '\n') + 1
		s = s[:lineStart] + s[e:]
	}
	return s
}

// ---------- route list (state) + zone generation ----------

func (d *DNSManager) List() ([]DNSRoute, error) {
	data, err := os.ReadFile(d.statePath)
	if os.IsNotExist(err) {
		return []DNSRoute{}, nil
	}
	if err != nil {
		return nil, err
	}
	var routes []DNSRoute
	if len(data) > 0 {
		if err := json.Unmarshal(data, &routes); err != nil {
			return nil, err
		}
	}
	return routes, nil
}

// Save validates and persists the route list, regenerates the RPZ zone and
// reloads BIND. Returns the saved routes.
func (d *DNSManager) Save(routes []DNSRoute) error {
	for i := range routes {
		routes[i].Domain = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(routes[i].Domain, ".")))
		routes[i].IP = strings.TrimSpace(routes[i].IP)
		if routes[i].Domain == "" || !validDomain(routes[i].Domain) {
			return fmt.Errorf("invalid domain %q", routes[i].Domain)
		}
		if net.ParseIP(routes[i].IP) == nil {
			return fmt.Errorf("invalid IP %q for %s", routes[i].IP, routes[i].Domain)
		}
	}
	if err := d.WriteState(routes); err != nil {
		return err
	}
	if err := d.writeZone(routes); err != nil {
		return err
	}
	return d.reloadZone()
}

// WriteState persists the route list only (no BIND reload). Used when only the
// via-client mapping changed — that affects iroutes, not DNS answers.
func (d *DNSManager) WriteState(routes []DNSRoute) error {
	data, _ := json.MarshalIndent(routes, "", "  ")
	return os.WriteFile(d.statePath, data, 0o644)
}

// writeZone renders the RPZ zone file from the routes.
func (d *DNSManager) writeZone(routes []DNSRoute) error {
	serial := time.Now().Unix()
	var b strings.Builder
	fmt.Fprintf(&b, "$TTL 60\n$ORIGIN %s.\n", d.zoneName)
	fmt.Fprintf(&b, "@ IN SOA localhost. root.localhost. ( %d 3600 600 86400 60 )\n", serial)
	b.WriteString("@ IN NS localhost.\n")
	for _, r := range routes {
		fmt.Fprintf(&b, "%s IN A %s\n", r.Domain, r.IP)
		fmt.Fprintf(&b, "*.%s IN A %s\n", r.Domain, r.IP)
	}
	return os.WriteFile(d.zoneFile, []byte(b.String()), 0o644)
}

// ---------- BIND control ----------

func (d *DNSManager) checkAndReload() error {
	if out, err := exec.Command("named-checkconf").CombinedOutput(); err != nil {
		return fmt.Errorf("named-checkconf: %v\n%s", err, out)
	}
	return d.reconfig()
}

func (d *DNSManager) reconfig() error {
	out, err := exec.Command("rndc", "reconfig").CombinedOutput()
	if err != nil {
		return fmt.Errorf("rndc reconfig: %v\n%s", err, out)
	}
	return nil
}

func (d *DNSManager) reloadZone() error {
	if out, err := exec.Command("rndc", "reload", d.zoneName).CombinedOutput(); err != nil {
		return fmt.Errorf("rndc reload: %v\n%s", err, out)
	}
	return nil
}

// ---------- BIND install / uninstall ----------

// InstallBIND installs and starts BIND with a basic recursive config for the VPN.
func (d *DNSManager) InstallBIND() (string, error) {
	if d.Info().Installed {
		return "", fmt.Errorf("a DNS server (BIND) is already installed")
	}
	out, err := exec.Command("bash", "-c",
		"DEBIAN_FRONTEND=noninteractive apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y bind9 bind9utils && systemctl enable --now named").CombinedOutput()
	return string(out), err
}

// UninstallBIND purges BIND. Destructive: removes the resolver entirely.
func (d *DNSManager) UninstallBIND() (string, error) {
	if !d.Info().Installed {
		return "", fmt.Errorf("BIND is not installed")
	}
	out, err := exec.Command("bash", "-c",
		"systemctl disable --now named bind9 2>/dev/null; DEBIAN_FRONTEND=noninteractive apt-get purge -y bind9 bind9utils").CombinedOutput()
	return string(out), err
}

// ---------- validation ----------

func validDomain(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}
