package main

import (
	"embed"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"strings"
)

//go:embed templates/*.html
var templatesFS embed.FS

var tmpl = template.Must(template.New("").Funcs(template.FuncMap{
	"bytes": humanBytes,
	"nm":    splitNetMask,
}).ParseFS(templatesFS, "templates/*.html"))

// splitNetMask splits an "network netmask" string into a 2-element slice.
func splitNetMask(s string) []string {
	f := strings.Fields(s)
	out := []string{"", ""}
	if len(f) > 0 {
		out[0] = f[0]
	}
	if len(f) > 1 {
		out[1] = f[1]
	}
	return out
}

// Admin holds the web handlers.
type Admin struct {
	mgr  *Manager
	dns  *DNSManager
	auth *Auth
}

func NewAdmin(mgr *Manager, dns *DNSManager, auth *Auth) *Admin {
	return &Admin{mgr: mgr, dns: dns, auth: auth}
}

func (ad *Admin) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", ad.login)
	mux.HandleFunc("/logout", ad.logout)
	mux.HandleFunc("/", ad.guard(ad.dashboard))
	mux.HandleFunc("/clients", ad.guard(ad.clients))
	mux.HandleFunc("/clients/create", ad.guard(ad.createClient))
	mux.HandleFunc("/clients/revoke", ad.guard(ad.revokeClient))
	mux.HandleFunc("/clients/staticip", ad.guard(ad.setStaticIP))
	mux.HandleFunc("/clients/fulltunnel", ad.guard(ad.setFullTunnel))
	mux.HandleFunc("/clients/iroutes", ad.guard(ad.setIRoutes))
	mux.HandleFunc("/clients/download", ad.guard(ad.downloadClient))
	mux.HandleFunc("/routes", ad.guard(ad.routes))
	mux.HandleFunc("/routes/save", ad.guard(ad.saveRoutes))
	mux.HandleFunc("/iroutes", ad.guard(ad.clientIroutes))
	mux.HandleFunc("/iroutes/save", ad.guard(ad.saveClientIroutes))
	mux.HandleFunc("/iroutes/delete", ad.guard(ad.deleteClientIroute))
	mux.HandleFunc("/dnsroutes", ad.guard(ad.dnsRoutes))
	mux.HandleFunc("/dnsroutes/save", ad.guard(ad.saveDNSRoutes))
	mux.HandleFunc("/service/restart", ad.guard(ad.restart))
	mux.HandleFunc("/setup", ad.guard(ad.setup))
	mux.HandleFunc("/setup/uninstall", ad.guard(ad.uninstall))
	mux.HandleFunc("/setup/dns/install", ad.guard(ad.dnsInstall))
	mux.HandleFunc("/setup/dns/uninstall", ad.guard(ad.dnsUninstall))
	mux.HandleFunc("/setup/dns/enable", ad.guard(ad.dnsEnable))
	mux.HandleFunc("/setup/dns/disable", ad.guard(ad.dnsDisable))
	return mux
}

func (ad *Admin) guard(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !ad.auth.SessionValid(r) {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		h(w, r)
	}
}

// ---------- auth pages ----------

func (ad *Admin) login(w http.ResponseWriter, r *http.Request) {
	if ad.auth.SessionValid(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		if ad.auth.CheckPassword(r.FormValue("password")) {
			ad.auth.IssueCookie(w)
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		ad.render(w, "login", map[string]any{"Error": "Incorrect password"})
		return
	}
	ad.render(w, "login", map[string]any{})
}

func (ad *Admin) logout(w http.ResponseWriter, r *http.Request) {
	ad.auth.ClearCookie(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// ---------- dashboard ----------

func (ad *Admin) dashboard(w http.ResponseWriter, r *http.Request) {
	if !ad.mgr.Installed() {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	clients, _ := ad.mgr.ListClients()
	online := ad.mgr.OnlineClients()
	total, revoked := 0, 0
	for _, c := range clients {
		if c.Revoked {
			revoked++
		} else {
			total++
		}
	}
	ad.renderPage(w, r, "dashboard", "dashboard", map[string]any{
		"Active":  ad.mgr.ServiceActive(),
		"Online":  online,
		"NumOn":   len(online),
		"Total":   total,
		"Revoked": revoked,
	})
}

// ---------- clients ----------

func (ad *Admin) clients(w http.ResponseWriter, r *http.Request) {
	clients, err := ad.mgr.ListClients()
	if err != nil {
		ad.renderPage(w, r, "clients", "clients", map[string]any{"Error": err.Error()})
		return
	}
	var active, revoked []Client
	for _, c := range clients {
		if c.Revoked {
			revoked = append(revoked, c)
		} else {
			active = append(active, c)
		}
	}
	ad.renderPage(w, r, "clients", "clients", map[string]any{"Clients": active, "Revoked": revoked})
}

func (ad *Admin) createClient(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/clients", http.StatusSeeOther)
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	ip := strings.TrimSpace(r.FormValue("static_ip"))
	if err := ad.mgr.CreateClient(name); err != nil {
		ad.redirectMsg(w, "/clients", "error", err.Error())
		return
	}
	if ip != "" {
		if err := ad.mgr.SetStaticIP(name, ip); err != nil {
			ad.redirectMsg(w, "/clients", "error", "client created, but static IP failed: "+err.Error())
			return
		}
	}
	ad.redirectMsg(w, "/clients", "notice", "Created client "+name)
}

func (ad *Admin) revokeClient(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/clients", http.StatusSeeOther)
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	iroutes := ad.mgr.ClientIRoutes(name) // capture before removing the CCD
	if err := ad.mgr.RevokeClient(name); err != nil {
		ad.redirectMsg(w, "/clients", "error", err.Error())
		return
	}
	// a revoked client is gone: drop its CCD (static IP, iroutes, full-tunnel)
	// and any pushed routes that pointed at it, and re-sync DNS via-clients.
	_ = ad.mgr.RemoveCCD(name)
	restart, _ := ad.mgr.ReconcilePushRoutes(iroutes, nil)
	ad.syncDNSViaFromIRoutes()
	msg := "Revoked " + name + " (takes effect on reconnect); removed its iroutes/config."
	if restart {
		msg += " It had pushed routes — restart the service to apply their removal."
	}
	ad.redirectMsg(w, "/clients", "notice", msg)
}

func (ad *Admin) setStaticIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/clients", http.StatusSeeOther)
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	ip := strings.TrimSpace(r.FormValue("ip"))
	if err := ad.mgr.SetStaticIP(name, ip); err != nil {
		ad.redirectMsg(w, "/clients", "error", err.Error())
		return
	}
	msg := "Assigned " + ip + " to " + name + " (applies on reconnect)"
	if ip == "" {
		msg = "Cleared static IP for " + name
	}
	ad.redirectMsg(w, "/clients", "notice", msg)
}

func (ad *Admin) setFullTunnel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/clients", http.StatusSeeOther)
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	on := r.FormValue("on") == "on"
	if err := ad.mgr.SetFullTunnel(name, on); err != nil {
		ad.redirectMsg(w, "/clients", "error", err.Error())
		return
	}
	state := "disabled"
	if on {
		state = "enabled"
	}
	ad.redirectMsg(w, "/clients", "notice", "Full tunnel "+state+" for "+name+" (applies on reconnect)")
}

func (ad *Admin) setIRoutes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/clients", http.StatusSeeOther)
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	// Each line of "entries" is "network netmask push" (push = 1|0).
	var subnets, pushWanted []string
	for _, line := range nonEmptyLines(r.FormValue("entries")) {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] == "" {
			continue
		}
		mask := "255.255.255.255" // bare network entry → single host
		if len(f) >= 2 {
			mask = f[1]
		}
		sub := f[0] + " " + mask
		subnets = append(subnets, sub)
		if len(f) >= 3 && f[2] == "1" {
			pushWanted = append(pushWanted, sub)
		}
	}

	// scope = old + new iroutes of this client, so deletions also drop their push
	scope := append(ad.mgr.ClientIRoutes(name), subnets...)

	if err := ad.mgr.SetIRoutes(name, subnets); err != nil {
		ad.redirectMsg(w, "/clients", "error", err.Error())
		return
	}
	changed, err := ad.mgr.ReconcilePushRoutes(scope, pushWanted)
	if err != nil {
		ad.redirectMsg(w, "/clients", "error", "subnets saved, but updating pushed routes failed: "+err.Error())
		return
	}
	ad.syncDNSViaFromIRoutes() // keep DNS-route via-client in sync
	msg := "Updated routed subnets for " + name + " (applies on reconnect)"
	if changed {
		msg = "Updated routed subnets for " + name + ". Pushed-route changes need a service restart to take effect."
	}
	ad.redirectMsg(w, "/clients", "notice", msg)
}

func (ad *Admin) downloadClient(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	full := r.URL.Query().Get("full") == "1"
	data, err := ad.mgr.BuildOvpn(name, full)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	filename := name + ".ovpn"
	if full {
		filename = name + "-fulltunnel.ovpn"
	}
	w.Header().Set("Content-Type", "application/x-openvpn-profile")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Write(data)
}

// ---------- routes ----------

func (ad *Admin) routes(w http.ResponseWriter, r *http.Request) {
	rc, err := ad.mgr.GetRoutes()
	if err != nil {
		ad.renderPage(w, r, "routes", "routes", map[string]any{"Error": err.Error()})
		return
	}
	ad.renderPage(w, r, "routes", "routes", map[string]any{
		"PushRoutes":   strings.Join(rc.PushRoutes, "\n"),
		"ServerRoutes": strings.Join(rc.ServerRoutes, "\n"),
		"DNS":          strings.Join(rc.DNS, "\n"),
	})
}

func (ad *Admin) saveRoutes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/routes", http.StatusSeeOther)
		return
	}
	rc := RoutesConfig{
		PushRoutes:   nonEmptyLines(r.FormValue("push_routes")),
		ServerRoutes: nonEmptyLines(r.FormValue("server_routes")),
		DNS:          nonEmptyLines(r.FormValue("dns")),
	}
	if err := ad.mgr.SaveRoutes(rc); err != nil {
		ad.redirectMsg(w, "/routes", "error", err.Error())
		return
	}
	ad.redirectMsg(w, "/routes", "notice", "Saved. Restart the service to apply (this briefly disconnects all clients).")
}

func (ad *Admin) restart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	back := r.FormValue("back")
	if back == "" {
		back = "/"
	}
	if err := ad.mgr.RestartService(); err != nil {
		ad.redirectMsg(w, back, "error", err.Error())
		return
	}
	ad.redirectMsg(w, back, "notice", "OpenVPN service restarted.")
}

// ---------- Client iroutes (aggregate view) ----------

func (ad *Admin) clientIroutes(w http.ResponseWriter, r *http.Request) {
	var names []string
	if clients, e := ad.mgr.ListClients(); e == nil {
		for _, c := range clients {
			if !c.Revoked && !c.Expired {
				names = append(names, c.Name)
			}
		}
	}
	ad.renderPage(w, r, "iroutes", "iroutes", map[string]any{
		"Rows":    ad.mgr.AllIRoutes(),
		"Clients": names,
	})
}

// saveClientIroutes upserts a single iroute record (add via popup, or edit a
// row in place). orig_* identify the row being edited so a changed subnet/client
// is moved rather than duplicated.
func (ad *Admin) saveClientIroutes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/iroutes", http.StatusSeeOther)
		return
	}
	client := strings.TrimSpace(r.FormValue("client"))
	net := strings.TrimSpace(r.FormValue("net"))
	mask := strings.TrimSpace(r.FormValue("mask"))
	if mask == "" {
		mask = "255.255.255.255"
	}
	push := r.FormValue("push") == "on" || r.FormValue("push") == "1"
	note := strings.TrimSpace(r.FormValue("note"))
	origClient := strings.TrimSpace(r.FormValue("orig_client"))
	origSubnet := strings.TrimSpace(r.FormValue("orig_subnet"))

	if client == "" || net == "" {
		ad.redirectMsg(w, "/iroutes", "error", "client and network are required")
		return
	}
	newSubnet := net + " " + mask
	if err := validNetMask(newSubnet); err != nil {
		ad.redirectMsg(w, "/iroutes", "error", err.Error())
		return
	}
	// moved/edited: drop the old line first
	if origClient != "" && (origClient != client || origSubnet != newSubnet) {
		if err := ad.mgr.RemoveIRouteLine(origClient, origSubnet); err != nil {
			ad.redirectMsg(w, "/iroutes", "error", err.Error())
			return
		}
	}
	if err := ad.mgr.AddIRouteLine(client, newSubnet); err != nil {
		ad.redirectMsg(w, "/iroutes", "error", err.Error())
		return
	}
	if err := ad.mgr.SetIRouteNote(client, newSubnet, note); err != nil {
		ad.redirectMsg(w, "/iroutes", "error", err.Error())
		return
	}
	scope := []string{newSubnet}
	if origSubnet != "" && origSubnet != newSubnet {
		scope = append(scope, origSubnet)
	}
	var want []string
	if push {
		want = []string{newSubnet}
	}
	restart, err := ad.mgr.ReconcilePushRoutes(scope, want)
	if err != nil {
		ad.redirectMsg(w, "/iroutes", "error", err.Error())
		return
	}
	ad.syncDNSViaFromIRoutes()
	msg := "Saved iroute " + newSubnet + " for " + client + " (applies on reconnect)."
	if restart {
		msg += " Pushed-route change needs a service restart."
	}
	ad.redirectMsg(w, "/iroutes", "notice", msg)
}

func (ad *Admin) deleteClientIroute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/iroutes", http.StatusSeeOther)
		return
	}
	client := strings.TrimSpace(r.FormValue("client"))
	subnet := strings.TrimSpace(r.FormValue("subnet"))
	if err := ad.mgr.RemoveIRouteLine(client, subnet); err != nil {
		ad.redirectMsg(w, "/iroutes", "error", err.Error())
		return
	}
	restart, _ := ad.mgr.ReconcilePushRoutes([]string{subnet}, nil)
	ad.syncDNSViaFromIRoutes()
	msg := "Deleted iroute " + subnet + " from " + client + "."
	if restart {
		msg += " Pushed-route change needs a service restart."
	}
	ad.redirectMsg(w, "/iroutes", "notice", msg)
}

// syncDNSViaFromIRoutes re-derives each DNS route's via-client from the actual
// iroutes, so the DNS page always reflects reality after iroute edits elsewhere.
func (ad *Admin) syncDNSViaFromIRoutes() {
	routes, err := ad.dns.List()
	if err != nil || len(routes) == 0 {
		return
	}
	owners := ad.mgr.IRouteOwners()
	changed := false
	for i := range routes {
		host := routes[i].IP + " 255.255.255.255"
		via := owners[host]
		if routes[i].ViaClient != via {
			routes[i].ViaClient = via
			changed = true
		}
	}
	if changed {
		_ = ad.dns.WriteState(routes)
	}
}

// ---------- Static DNS routes (RPZ overrides + optional via-client) ----------

func (ad *Admin) dnsRoutes(w http.ResponseWriter, r *http.Request) {
	routes, err := ad.dns.List()
	if err != nil {
		ad.renderPage(w, r, "dnsroutes", "dnsroutes", map[string]any{"Error": err.Error()})
		return
	}
	// active client names for the "via" dropdown
	var names []string
	if clients, e := ad.mgr.ListClients(); e == nil {
		for _, c := range clients {
			if !c.Revoked && !c.Expired {
				names = append(names, c.Name)
			}
		}
	}
	ad.renderPage(w, r, "dnsroutes", "dnsroutes", map[string]any{
		"Routes":  routes,
		"Clients": names,
		"Enabled": ad.dns.OverridesEnabled(),
	})
}

func (ad *Admin) saveDNSRoutes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/dnsroutes", http.StatusSeeOther)
		return
	}
	if !ad.dns.OverridesEnabled() {
		ad.redirectMsg(w, "/dnsroutes", "error", "DNS overrides are not enabled yet — enable them on the Setup page first.")
		return
	}
	// each entry line: "domain ip [via]"
	var routes []DNSRoute
	for _, line := range nonEmptyLines(r.FormValue("entries")) {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		dr := DNSRoute{Domain: f[0], IP: f[1]}
		if len(f) >= 3 && f[2] != "-" {
			dr.ViaClient = f[2]
		}
		routes = append(routes, dr)
	}

	old, _ := ad.dns.List()
	if err := ad.dns.Save(routes); err != nil {
		ad.redirectMsg(w, "/dnsroutes", "error", err.Error())
		return
	}
	restart, err := ad.reconcileDNSRouting(old, routes)
	if err != nil {
		ad.redirectMsg(w, "/dnsroutes", "error", "DNS overrides saved, but routing update failed: "+err.Error())
		return
	}
	msg := "Saved DNS overrides (live)."
	if restart {
		msg = "Saved DNS overrides (live). Routing changes (pushed routes) need a service restart to apply."
	}
	ad.redirectMsg(w, "/dnsroutes", "notice", msg)
}

// reconcileDNSRouting syncs per-IP iroute (on the chosen client) and pushed
// routes to match the via-client assignments. Returns whether server.conf
// changed (needs a restart).
func (ad *Admin) reconcileDNSRouting(old, cur []DNSRoute) (bool, error) {
	host := func(ip string) string { return ip + " 255.255.255.255" }
	oldVia := map[string]string{}
	for _, r := range old {
		if r.ViaClient != "" {
			oldVia[r.IP] = r.ViaClient
		}
	}
	newVia := map[string]string{}
	for _, r := range cur {
		if r.ViaClient != "" {
			newVia[r.IP] = r.ViaClient
		}
	}
	// remove iroutes that disappeared or moved to another client
	for ip, cl := range oldVia {
		if newVia[ip] != cl {
			if err := ad.mgr.RemoveIRouteLine(cl, host(ip)); err != nil {
				return false, err
			}
		}
	}
	// add current iroutes
	for ip, cl := range newVia {
		if err := ad.mgr.AddIRouteLine(cl, host(ip)); err != nil {
			return false, err
		}
	}
	// reconcile pushed routes: scope = all via IPs (old+new), want = current via IPs
	scope := []string{}
	for ip := range oldVia {
		scope = append(scope, host(ip))
	}
	want := []string{}
	for ip := range newVia {
		want = append(want, host(ip))
		scope = append(scope, host(ip))
	}
	return ad.mgr.ReconcilePushRoutes(scope, want)
}

// ---------- DNS server setup (install / uninstall / enable overrides) ----------

func (ad *Admin) dnsInstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	if out, err := ad.dns.InstallBIND(); err != nil {
		ad.redirectMsg(w, "/setup", "error", "DNS install failed: "+err.Error()+"\n"+out)
		return
	}
	ad.redirectMsg(w, "/setup", "notice", "BIND installed.")
}

func (ad *Admin) dnsUninstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	if r.FormValue("confirm") != "REMOVE" {
		ad.redirectMsg(w, "/setup", "error", "Type REMOVE to confirm DNS uninstall")
		return
	}
	if out, err := ad.dns.UninstallBIND(); err != nil {
		ad.redirectMsg(w, "/setup", "error", "DNS uninstall failed: "+err.Error()+"\n"+out)
		return
	}
	ad.redirectMsg(w, "/setup", "notice", "BIND removed.")
}

func (ad *Admin) dnsEnable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	if err := ad.dns.EnableOverrides(); err != nil {
		ad.redirectMsg(w, "/setup", "error", err.Error())
		return
	}
	ad.redirectMsg(w, "/setup", "notice", "DNS overrides enabled (RPZ wired into BIND).")
}

func (ad *Admin) dnsDisable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	if err := ad.dns.DisableOverrides(); err != nil {
		ad.redirectMsg(w, "/setup", "error", err.Error())
		return
	}
	ad.redirectMsg(w, "/setup", "notice", "DNS overrides disabled.")
}

// ---------- setup (install / uninstall) ----------

func (ad *Admin) setup(w http.ResponseWriter, r *http.Request) {
	ad.renderPage(w, r, "setup", "setup", map[string]any{
		"Installed":   ad.mgr.Installed(),
		"DNS":         ad.dns.Info(),
		"DNSOverride": ad.dns.OverridesEnabled(),
	})
}

func (ad *Admin) uninstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	if r.FormValue("confirm") != "REMOVE" {
		ad.redirectMsg(w, "/setup", "error", `Type REMOVE to confirm uninstall`)
		return
	}
	out, err := ad.mgr.Uninstall()
	if err != nil {
		ad.redirectMsg(w, "/setup", "error", "uninstall failed: "+err.Error()+"\n"+out)
		return
	}
	ad.redirectMsg(w, "/setup", "notice", "OpenVPN removed.")
}

// ---------- helpers ----------

func (ad *Admin) render(w http.ResponseWriter, name string, data map[string]any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.ExecuteTemplate(w, name, data); err != nil {
		log.Printf("template %s: %v", name, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}

// renderPage adds nav state + flash messages from the query string.
func (ad *Admin) renderPage(w http.ResponseWriter, r *http.Request, name, active string, data map[string]any) {
	data["Active"] = active
	data["Notice"] = r.URL.Query().Get("notice")
	if data["Error"] == nil {
		data["Error"] = r.URL.Query().Get("error")
	}
	data["Installed"] = ad.mgr.Installed()
	ad.render(w, name, data)
}

func (ad *Admin) redirectMsg(w http.ResponseWriter, path, kind, msg string) {
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	w.Header().Set("Location", path+sep+kind+"="+url.QueryEscape(msg))
	w.WriteHeader(http.StatusSeeOther)
}

func nonEmptyLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(l); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func humanBytes(n int64) string {
	const u = 1024
	if n < u {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(u), 0
	for x := n / u; x >= u; x /= u {
		div *= u
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
