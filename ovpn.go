package main

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Paths / constants for the Nyr openvpn-install.sh layout.
const (
	defaultServerDir = "/etc/openvpn/server"
	serviceName      = "openvpn-server@server"
)

// nameRe matches a valid client name (same charset the Nyr script keeps).
var nameRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// Manager wraps a detected OpenVPN installation and exposes safe operations.
type Manager struct {
	dir        string // /etc/openvpn/server
	easyrsa    string // <dir>/easy-rsa
	pki        string // <dir>/easy-rsa/pki
	serverConf string // <dir>/server.conf
	ccdDir     string // client-config-dir (e.g. /etc/openvpn/client_conf)
	statusPath string // resolved status log path
	crlPath    string // <dir>/crl.pem
	tcKey      string // <dir>/tc.key
	caCrt      string // <dir>/easy-rsa/pki/ca.crt
	clientTmpl string // <dir>/client-common.txt
	installSh  string // vendored openvpn-install.sh
	network    net.IP // server network base, e.g. 10.8.0.0
	netmask    string // e.g. 255.255.255.0
}

// NewManager detects the installation rooted at dir (empty = default).
func NewManager(dir, installSh string) *Manager {
	if dir == "" {
		dir = defaultServerDir
	}
	m := &Manager{
		dir:        dir,
		easyrsa:    filepath.Join(dir, "easy-rsa"),
		pki:        filepath.Join(dir, "easy-rsa", "pki"),
		serverConf: filepath.Join(dir, "server.conf"),
		crlPath:    filepath.Join(dir, "crl.pem"),
		tcKey:      filepath.Join(dir, "tc.key"),
		caCrt:      filepath.Join(dir, "easy-rsa", "pki", "ca.crt"),
		clientTmpl: filepath.Join(dir, "client-common.txt"),
		installSh:  installSh,
		ccdDir:     "/etc/openvpn/client_conf",
		statusPath: filepath.Join(dir, "openvpn-status.log"),
		netmask:    "255.255.255.0",
	}
	m.refreshFromConf()
	return m
}

// Installed reports whether server.conf exists.
func (m *Manager) Installed() bool { return fileExists(m.serverConf) }

// refreshFromConf re-reads server.conf to pick up ccd dir, status path, network.
func (m *Manager) refreshFromConf() {
	f, err := os.Open(m.serverConf)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "client-config-dir "):
			m.ccdDir = strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "client-config-dir ")), `"`)
		case strings.HasPrefix(line, "status "):
			p := strings.Fields(line)[1]
			if !filepath.IsAbs(p) {
				p = filepath.Join(m.dir, p)
			}
			m.statusPath = p
		case strings.HasPrefix(line, "server "):
			fs := strings.Fields(line)
			if len(fs) >= 3 {
				m.network = net.ParseIP(fs[1])
				m.netmask = fs[2]
			}
		}
	}
}

// ---------- Clients (PKI) ----------

// Client is one entry from pki/index.txt (excluding the server cert).
type Client struct {
	Name       string
	Revoked    bool
	Expired    bool
	Expiry     time.Time
	Serial     string
	StaticIP   string   // from CCD ifconfig-push, if set
	FullTunnel bool     // CCD pushes redirect-gateway (all traffic via VPN)
	IRoutes    []IRoute // CCD iroute subnets routed behind this client
	Online     bool
	VirtualIP  string // current VPN IP from status log, if online
	RealAddr   string
}

// IRoute is a subnet routed behind a client, with whether it is also pushed
// to all clients via server.conf.
type IRoute struct {
	Subnet string // "network netmask"
	Pushed bool
	Note   string // free-text label, stored as a CCD comment
}

var indexDateLayout = "060102150405Z"

// ListClients parses index.txt, merges CCD static IPs and live status.
func (m *Manager) ListClients() ([]Client, error) {
	data, err := os.ReadFile(filepath.Join(m.pki, "index.txt"))
	if err != nil {
		return nil, fmt.Errorf("read index.txt: %w", err)
	}
	online := m.onlineByName() // name -> status entry
	ccd := m.ccdAll()          // name -> CCD info (static ip, full tunnel)
	pushed := m.pushedSet()    // server.conf pushed routes

	var out []Client
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		fs := strings.Split(line, "\t")
		if len(fs) < 6 {
			continue
		}
		cn := cnFromSubject(fs[len(fs)-1])
		if cn == "" || cn == "server" {
			continue
		}
		c := Client{
			Name:       cn,
			Revoked:    strings.HasPrefix(fs[0], "R"),
			Serial:     fs[3],
			StaticIP:   ccd[cn].StaticIP,
			FullTunnel: ccd[cn].FullTunnel,
		}
		for _, sub := range ccd[cn].IRoutes {
			c.IRoutes = append(c.IRoutes, IRoute{Subnet: sub, Pushed: pushed[sub], Note: ccd[cn].Notes[sub]})
		}
		if t, e := time.Parse(indexDateLayout, fs[1]); e == nil {
			c.Expiry = t
			c.Expired = time.Now().After(t)
		}
		if st, ok := online[cn]; ok {
			c.Online = true
			c.VirtualIP = st.VirtualIP
			c.RealAddr = st.RealAddr
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Online != out[j].Online {
			return out[i].Online // online first
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

func cnFromSubject(subj string) string {
	for _, part := range strings.Split(subj, "/") {
		if strings.HasPrefix(part, "CN=") {
			return strings.TrimPrefix(part, "CN=")
		}
	}
	return ""
}

// CreateClient builds a new client cert (nopass, 10y) via easyrsa.
func (m *Manager) CreateClient(name string) error {
	if !nameRe.MatchString(name) {
		return fmt.Errorf("invalid name: use letters, digits, underscore or hyphen only")
	}
	if m.clientExists(name) {
		return fmt.Errorf("client %q already exists", name)
	}
	cmd := exec.Command("./easyrsa", "build-client-full", name, "nopass")
	cmd.Dir = m.easyrsa
	cmd.Env = append(os.Environ(), "EASYRSA_CERT_EXPIRE=3650", "EASYRSA_BATCH=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("easyrsa build-client-full: %v\n%s", err, out)
	}
	return nil
}

// RevokeClient revokes a cert and regenerates the CRL (no service restart).
func (m *Manager) RevokeClient(name string) error {
	if !m.clientExists(name) {
		return fmt.Errorf("client %q does not exist", name)
	}
	revoke := exec.Command("./easyrsa", "--batch", "revoke", name)
	revoke.Dir = m.easyrsa
	revoke.Env = append(os.Environ(), "EASYRSA_BATCH=1")
	if out, err := revoke.CombinedOutput(); err != nil {
		return fmt.Errorf("easyrsa revoke: %v\n%s", err, out)
	}
	gen := exec.Command("./easyrsa", "gen-crl")
	gen.Dir = m.easyrsa
	gen.Env = append(os.Environ(), "EASYRSA_CRL_DAYS=3650", "EASYRSA_BATCH=1")
	if out, err := gen.CombinedOutput(); err != nil {
		return fmt.Errorf("easyrsa gen-crl: %v\n%s", err, out)
	}
	// publish the new CRL where the running server reads it (re-read per connection)
	src := filepath.Join(m.pki, "crl.pem")
	if err := copyFile(src, m.crlPath, 0o644); err != nil {
		return fmt.Errorf("publish crl: %w", err)
	}
	_ = chownNobody(m.crlPath)
	return nil
}

// BuildOvpn assembles the inline .ovpn for a client (same as the Nyr script).
// When fullTunnel is true it adds redirect-gateway so all client traffic
// goes through the VPN (client-side directive baked into this profile).
func (m *Manager) BuildOvpn(name string, fullTunnel bool) ([]byte, error) {
	if !nameRe.MatchString(name) || !m.clientExists(name) {
		return nil, fmt.Errorf("client %q does not exist", name)
	}
	common, err := os.ReadFile(m.clientTmpl)
	if err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(m.caCrt)
	if err != nil {
		return nil, err
	}
	certRaw, err := os.ReadFile(filepath.Join(m.pki, "issued", name+".crt"))
	if err != nil {
		return nil, err
	}
	key, err := os.ReadFile(filepath.Join(m.pki, "private", name+".key"))
	if err != nil {
		return nil, err
	}
	tc, err := os.ReadFile(m.tcKey)
	if err != nil {
		return nil, err
	}

	var b strings.Builder
	b.Write(common)
	if !strings.HasSuffix(string(common), "\n") {
		b.WriteByte('\n')
	}
	if fullTunnel {
		b.WriteString("redirect-gateway def1 bypass-dhcp\n")
	}
	b.WriteString("<ca>\n")
	b.Write(ca)
	b.WriteString("</ca>\n<cert>\n")
	b.WriteString(sectionFrom(string(certRaw), "-----BEGIN CERTIFICATE-----"))
	b.WriteString("</cert>\n<key>\n")
	b.Write(key)
	b.WriteString("</key>\n<tls-crypt>\n")
	b.WriteString(sectionFrom(string(tc), "-----BEGIN OpenVPN Static key"))
	b.WriteString("</tls-crypt>\n")
	return []byte(b.String()), nil
}

// sectionFrom returns the substring starting at the line containing marker.
func sectionFrom(s, marker string) string {
	idx := strings.Index(s, marker)
	if idx < 0 {
		return s
	}
	out := s[idx:]
	if !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	return out
}

func (m *Manager) clientExists(name string) bool {
	return fileExists(filepath.Join(m.pki, "issued", name+".crt"))
}

// ---------- Per-client config (CCD) ----------

const redirectGateway = `push "redirect-gateway def1 bypass-dhcp"`

// irouteNotePrefix tags a CCD comment that labels one iroute. Layout:
//
//	# iroute-note <net> <mask> <free text>
//
// The "<net> <mask>" key ties the note to its iroute regardless of line order,
// and the comment form is ignored by OpenVPN (unlike a risky trailing comment).
const irouteNotePrefix = "# iroute-note "

// ccdEntry is the parsed per-client CCD state we surface in the UI.
type ccdEntry struct {
	StaticIP   string
	FullTunnel bool
	IRoutes    []string
	Notes      map[string]string // subnet ("net mask") -> note
}

// ccdAll maps client name -> CCD info for every file in the CCD dir.
func (m *Manager) ccdAll() map[string]ccdEntry {
	out := map[string]ccdEntry{}
	entries, err := os.ReadDir(m.ccdDir)
	if err != nil {
		return out
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(m.ccdDir, e.Name()))
		if err != nil {
			continue
		}
		ent := ccdEntry{Notes: map[string]string{}}
		for _, line := range strings.Split(string(data), "\n") {
			t := strings.TrimSpace(line)
			if sub, note, ok := parseIRouteNote(t); ok {
				ent.Notes[sub] = note
				continue
			}
			f := strings.Fields(t)
			if len(f) >= 2 && f[0] == "ifconfig-push" {
				ent.StaticIP = f[1]
			}
			if strings.HasPrefix(t, `push "redirect-gateway`) {
				ent.FullTunnel = true
			}
			if len(f) >= 3 && f[0] == "iroute" {
				ent.IRoutes = append(ent.IRoutes, f[1]+" "+f[2])
			}
		}
		out[e.Name()] = ent
	}
	return out
}

// updateCCD rewrites a client's CCD file by applying modify to its lines,
// preserving any directives the modifier leaves intact. Deletes the file when
// no directives remain. Takes effect on the client's next reconnect.
func (m *Manager) updateCCD(name string, modify func(lines []string) []string) error {
	if !nameRe.MatchString(name) || !m.clientExists(name) {
		return fmt.Errorf("client %q does not exist", name)
	}
	if err := os.MkdirAll(m.ccdDir, 0o755); err != nil {
		return err
	}
	path := filepath.Join(m.ccdDir, name)

	var lines []string
	if data, err := os.ReadFile(path); err == nil {
		for _, l := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(l) != "" {
				lines = append(lines, l)
			}
		}
	}
	lines = modify(lines)

	var clean []string
	for _, l := range lines {
		if strings.TrimSpace(l) != "" {
			clean = append(clean, l)
		}
	}
	if len(clean) == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return os.WriteFile(path, []byte(strings.Join(clean, "\n")+"\n"), 0o644)
}

// SetStaticIP assigns (ip != "") or clears (ip == "") a client's fixed IP,
// preserving other directives (full-tunnel push, iroute, ...).
func (m *Manager) SetStaticIP(name, ip string) error {
	if ip != "" {
		if err := m.validateStaticIP(name, ip); err != nil {
			return err
		}
	}
	return m.updateCCD(name, func(lines []string) []string {
		out := lines[:0]
		for _, l := range lines {
			if f := strings.Fields(strings.TrimSpace(l)); len(f) >= 1 && f[0] == "ifconfig-push" {
				continue
			}
			out = append(out, l)
		}
		if ip != "" {
			out = append([]string{fmt.Sprintf("ifconfig-push %s %s", ip, m.netmask)}, out...)
		}
		return out
	})
}

// SetFullTunnel enables/disables routing all client traffic through the VPN by
// adding/removing a pushed redirect-gateway in the client's CCD file.
func (m *Manager) SetFullTunnel(name string, on bool) error {
	return m.updateCCD(name, func(lines []string) []string {
		out := lines[:0]
		for _, l := range lines {
			if strings.HasPrefix(strings.TrimSpace(l), `push "redirect-gateway`) {
				continue
			}
			out = append(out, l)
		}
		if on {
			out = append(out, redirectGateway)
		}
		return out
	})
}

// parseIRouteNote parses a "# iroute-note <net> <mask> <text>" comment line,
// returning the subnet key ("net mask") and the note text.
func parseIRouteNote(line string) (subnet, note string, ok bool) {
	if !strings.HasPrefix(line, irouteNotePrefix) {
		return "", "", false
	}
	rest := strings.TrimSpace(strings.TrimPrefix(line, irouteNotePrefix))
	f := strings.Fields(rest)
	if len(f) < 2 {
		return "", "", false
	}
	subnet = f[0] + " " + f[1]
	note = strings.TrimSpace(strings.Join(f[2:], " "))
	return subnet, note, true
}

// noteForSubnet reports whether a CCD line is the note comment for subnet.
func noteForSubnet(line, subnet string) bool {
	s, _, ok := parseIRouteNote(strings.TrimSpace(line))
	return ok && s == subnet
}

// SetIRoutes replaces the iroute subnets routed behind a client (CCD),
// preserving ifconfig-push / redirect-gateway. Each subnet is "net mask".
// Notes whose subnet survives are kept; notes for dropped subnets are pruned.
// Applies on the client's next reconnect; no server restart needed.
func (m *Manager) SetIRoutes(name string, subnets []string) error {
	for _, s := range subnets {
		if err := validNetMask(s); err != nil {
			return fmt.Errorf("subnet %q: %w", s, err)
		}
	}
	keep := toSet(subnets)
	return m.updateCCD(name, func(lines []string) []string {
		out := lines[:0]
		for _, l := range lines {
			t := strings.TrimSpace(l)
			if f := strings.Fields(t); len(f) >= 1 && f[0] == "iroute" {
				continue
			}
			if s, _, ok := parseIRouteNote(t); ok && !keep[s] {
				continue // orphan note for a removed subnet
			}
			out = append(out, l)
		}
		for _, s := range subnets {
			out = append(out, "iroute "+s)
		}
		return out
	})
}

// SetIRouteNote sets (note != "") or clears (note == "") the label comment for
// one of a client's iroutes, keyed by subnet. The iroute line itself is left
// untouched. Newlines are flattened so the comment stays on one line.
func (m *Manager) SetIRouteNote(name, subnet, note string) error {
	note = strings.TrimSpace(strings.NewReplacer("\n", " ", "\r", " ").Replace(note))
	return m.updateCCD(name, func(lines []string) []string {
		out := lines[:0]
		for _, l := range lines {
			if noteForSubnet(l, subnet) {
				continue // drop any existing note for this subnet
			}
			out = append(out, l)
		}
		if note != "" {
			out = append(out, irouteNotePrefix+subnet+" "+note)
		}
		return out
	})
}

// AddIRouteLine adds a single iroute subnet to a client's CCD if absent,
// leaving everything else intact.
func (m *Manager) AddIRouteLine(name, subnet string) error {
	return m.updateCCD(name, func(lines []string) []string {
		want := "iroute " + subnet
		for _, l := range lines {
			if strings.TrimSpace(l) == want {
				return lines
			}
		}
		return append(lines, want)
	})
}

// RemoveIRouteLine removes a single iroute subnet from a client's CCD.
func (m *Manager) RemoveIRouteLine(name, subnet string) error {
	if !m.clientExists(name) {
		return nil // client gone; nothing to clean
	}
	return m.updateCCD(name, func(lines []string) []string {
		want := "iroute " + subnet
		out := lines[:0]
		for _, l := range lines {
			if strings.TrimSpace(l) == want || noteForSubnet(l, subnet) {
				continue // drop the iroute and its note comment
			}
			out = append(out, l)
		}
		return out
	})
}

// ClientIRoutes returns the subnets currently routed behind a client (CCD).
func (m *Manager) ClientIRoutes(name string) []string {
	return m.ccdAll()[name].IRoutes
}

// RemoveCCD deletes a client's client-config-dir file (static IP, iroutes,
// full-tunnel push). Used when a client is revoked.
func (m *Manager) RemoveCCD(name string) error {
	err := os.Remove(filepath.Join(m.ccdDir, name))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// IRouteRow is a flattened iroute entry for the aggregate view.
type IRouteRow struct {
	Client string
	Subnet string // "network netmask"
	Pushed bool
	Note   string
}

// AllIRoutes returns every client's iroutes flattened, with push state,
// sorted by client then subnet.
func (m *Manager) AllIRoutes() []IRouteRow {
	pushed := m.pushedSet()
	var rows []IRouteRow
	for name, ent := range m.ccdAll() {
		for _, sub := range ent.IRoutes {
			rows = append(rows, IRouteRow{Client: name, Subnet: sub, Pushed: pushed[sub], Note: ent.Notes[sub]})
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Client != rows[j].Client {
			return strings.ToLower(rows[i].Client) < strings.ToLower(rows[j].Client)
		}
		return rows[i].Subnet < rows[j].Subnet
	})
	return rows
}

// IRouteOwners maps each iroute subnet to the (first) client that routes it.
func (m *Manager) IRouteOwners() map[string]string {
	out := map[string]string{}
	for name, ent := range m.ccdAll() {
		for _, sub := range ent.IRoutes {
			if _, ok := out[sub]; !ok {
				out[sub] = name
			}
		}
	}
	return out
}

// SetAllIRoutes replaces every affected client's iroutes with the given rows and
// reconciles pushed routes globally. Returns whether server.conf changed.
func (m *Manager) SetAllIRoutes(rows []IRouteRow) (bool, error) {
	byClient := map[string][]string{}
	var want, scope []string
	for _, r := range rows {
		if !m.clientExists(r.Client) {
			return false, fmt.Errorf("client %q does not exist", r.Client)
		}
		if err := validNetMask(r.Subnet); err != nil {
			return false, fmt.Errorf("subnet %q: %w", r.Subnet, err)
		}
		byClient[r.Client] = append(byClient[r.Client], r.Subnet)
		scope = append(scope, r.Subnet)
		if r.Pushed {
			want = append(want, r.Subnet)
		}
	}
	// every client that currently has iroutes is affected (so removals clear them)
	affected := map[string]bool{}
	for name, ent := range m.ccdAll() {
		if len(ent.IRoutes) > 0 {
			affected[name] = true
			scope = append(scope, ent.IRoutes...)
		}
	}
	for c := range byClient {
		affected[c] = true
	}
	for c := range affected {
		if err := m.SetIRoutes(c, byClient[c]); err != nil { // nil clears
			return false, err
		}
	}
	return m.ReconcilePushRoutes(scope, want)
}

// pushedSet returns the set of pushed routes currently in server.conf.
func (m *Manager) pushedSet() map[string]bool {
	rc, _ := m.GetRoutes()
	return toSet(rc.PushRoutes)
}

// ReconcilePushRoutes updates server.conf pushed routes for one client: it drops
// every subnet in `scope` that is not in `want`, then ensures `want` are present.
// Subnets outside `scope` are left untouched. Returns whether server.conf changed
// (true means a service restart is needed to apply it).
func (m *Manager) ReconcilePushRoutes(scope, want []string) (bool, error) {
	rc, err := m.GetRoutes()
	if err != nil {
		return false, err
	}
	scopeSet, wantSet := toSet(scope), toSet(want)
	var out []string
	seen := map[string]bool{}
	for _, r := range rc.PushRoutes {
		if scopeSet[r] && !wantSet[r] {
			continue // this client's subnet, no longer wanted -> drop
		}
		if !seen[r] {
			out = append(out, r)
			seen[r] = true
		}
	}
	for _, w := range want {
		if !seen[w] {
			out = append(out, w)
			seen[w] = true
		}
	}
	if sameStrings(out, rc.PushRoutes) {
		return false, nil
	}
	rc.PushRoutes = out
	return true, m.SaveRoutes(rc)
}

func toSet(ss []string) map[string]bool {
	out := map[string]bool{}
	for _, s := range ss {
		out[s] = true
	}
	return out
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// validateStaticIP checks the IP is in the server subnet, usable, and unused.
func (m *Manager) validateStaticIP(name, ip string) error {
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.To4() == nil {
		return fmt.Errorf("%q is not a valid IPv4 address", ip)
	}
	if m.network != nil {
		mask := net.IPMask(net.ParseIP("0.0.0.0").To4())
		if mm := net.ParseIP(m.netmask); mm != nil {
			mask = net.IPMask(mm.To4())
		}
		netw := m.network.Mask(mask)
		if !netw.Equal(parsed.Mask(mask)) {
			return fmt.Errorf("%s is outside the VPN subnet %s/%s", ip, m.network, m.netmask)
		}
	}
	last := parsed.To4()[3]
	if last == 0 || last == 255 {
		return fmt.Errorf("%s is a network/broadcast address", ip)
	}
	if m.network != nil && parsed.Equal(nextIP(m.network)) {
		return fmt.Errorf("%s is the server address", ip)
	}
	for other, ent := range m.ccdAll() {
		if other != name && ent.StaticIP == ip {
			return fmt.Errorf("%s is already assigned to client %q", ip, other)
		}
	}
	return nil
}

func nextIP(ip net.IP) net.IP {
	v := ip.To4()
	if v == nil {
		return ip
	}
	out := net.IP{v[0], v[1], v[2], v[3] + 1}
	return out
}

// ---------- Live status ----------

type statusEntry struct {
	Name      string
	RealAddr  string
	VirtualIP string
	BytesRecv int64
	BytesSent int64
	Since     string
}

func (m *Manager) onlineByName() map[string]statusEntry {
	out := map[string]statusEntry{}
	for _, e := range m.OnlineClients() {
		out[e.Name] = e
	}
	return out
}

// OnlineClients parses the status-version 2 CSV status log.
func (m *Manager) OnlineClients() []statusEntry {
	f, err := os.Open(m.statusPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []statusEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		fs := strings.Split(sc.Text(), ",")
		if len(fs) < 9 || fs[0] != "CLIENT_LIST" {
			continue
		}
		e := statusEntry{
			Name:      fs[1],
			RealAddr:  fs[2],
			VirtualIP: fs[3],
			Since:     fs[7],
		}
		e.BytesRecv, _ = strconv.ParseInt(fs[5], 10, 64)
		e.BytesSent, _ = strconv.ParseInt(fs[6], 10, 64)
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		return ipLess(out[i].VirtualIP, out[j].VirtualIP)
	})
	return out
}

// ipLess compares two IP strings numerically (ascending), falling back to a
// string compare if either does not parse.
func ipLess(a, b string) bool {
	ia, ib := net.ParseIP(a), net.ParseIP(b)
	if ia == nil || ib == nil {
		return a < b
	}
	return bytes.Compare(ia.To16(), ib.To16()) < 0
}

// ---------- Service control ----------

// ServiceActive reports whether the OpenVPN service is running.
func (m *Manager) ServiceActive() bool {
	out, _ := exec.Command("systemctl", "is-active", serviceName).Output()
	return strings.TrimSpace(string(out)) == "active"
}

// RestartService restarts the OpenVPN server (briefly drops all clients).
func (m *Manager) RestartService() error {
	out, err := exec.Command("systemctl", "restart", serviceName).CombinedOutput()
	if err != nil {
		return fmt.Errorf("restart: %v\n%s", err, out)
	}
	return nil
}
