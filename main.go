package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	var (
		listenAddr = env("LISTEN_ADDR", ":8080") // bind address, set to the chosen IP at deploy time
		ovpnDir    = env("OVPN_DIR", defaultServerDir)
		installSh  = env("INSTALL_SH", "/usr/local/share/openvpnmgr/openvpn-install.sh")
		namedOpts  = env("NAMED_OPTIONS", "/etc/bind/named.conf.options")
		namedLocal = env("NAMED_LOCAL", "/etc/bind/named.conf.local")
		rpzFile    = env("RPZ_FILE", "/etc/bind/rpz.openvpnmgr.db")
		dnsState   = env("DNS_STATE", "/etc/openvpnmgr/dnsroutes.json")
		password   = os.Getenv("ADMIN_PASSWORD")
	)
	if password == "" {
		log.Fatal("ADMIN_PASSWORD must be set to the admin password")
	}

	mgr := NewManager(ovpnDir, installSh)
	dns := NewDNSManager(namedOpts, namedLocal, rpzFile, dnsState)
	auth := NewAuth(password)
	admin := NewAdmin(mgr, dns, auth)

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           admin.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
	}

	go func() {
		if mgr.Installed() {
			log.Printf("OpenVPN detected at %s (service %s)", ovpnDir, serviceName)
		} else {
			log.Printf("OpenVPN not detected at %s — Setup page will offer installation", ovpnDir)
		}
		log.Printf("OpenVPN Manager listening on http://%s", listenAddr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server exited: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	log.Println("shutting down...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}
