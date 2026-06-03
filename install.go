package main

import (
	"fmt"
	"os/exec"
	"strings"
)

// InstallOptions are the answers fed to the Nyr installer on a fresh machine.
type InstallOptions struct {
	PublicIP  string // public IPv4 / hostname clients connect to
	Protocol  string // "udp" or "tcp"
	Port      string // e.g. "1194"
	FirstName string // first client name
}

// Install drives the vendored openvpn-install.sh on a fresh host by feeding
// the interactive prompts in order. Returns the combined script output.
//
// Prompt order (single-IPv4 host, public IP auto-detected):
//
//	protocol -> port -> DNS -> client name -> "press any key".
//
// When the host has multiple IPs or is behind NAT the script asks extra
// questions; for those cases run the script manually.
func (m *Manager) Install(o InstallOptions) (string, error) {
	if m.Installed() {
		return "", fmt.Errorf("OpenVPN is already installed")
	}
	proto := "1"
	if strings.EqualFold(o.Protocol, "tcp") {
		proto = "2"
	}
	port := o.Port
	if port == "" {
		port = "1194"
	}
	name := o.FirstName
	if name == "" {
		name = "client"
	}
	// protocol, port, DNS(1=current resolvers), client name, press-any-key
	answers := strings.Join([]string{proto, port, "1", name, ""}, "\n") + "\n"
	return m.runScript(answers)
}

// Uninstall drives the script's "Remove OpenVPN" menu path (option 3 -> yes).
// This stops the service and deletes /etc/openvpn/server. Irreversible.
func (m *Manager) Uninstall() (string, error) {
	if !m.Installed() {
		return "", fmt.Errorf("OpenVPN is not installed")
	}
	return m.runScript("3\ny\n")
}

func (m *Manager) runScript(stdin string) (string, error) {
	if m.installSh == "" || !fileExists(m.installSh) {
		return "", fmt.Errorf("installer script not found at %q", m.installSh)
	}
	cmd := exec.Command("bash", m.installSh)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return string(out), err
}
