// All application listeners live in the userspace corporate tailnet.
// Both CLI traffic and end-to-end OpenSSH traverse the same authenticated API.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"time"

	"github.com/TykTechnologies/miso/internal/controller"
	"github.com/TykTechnologies/miso/internal/deployment"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"golang.org/x/net/netutil"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
)

const dir = "/var/lib/" + deployment.ControllerName
const etc = "/etc/" + deployment.ControllerName

var enroll = regexp.MustCompile("https://login[.]tailscale[.]com/a/[a-zA-Z0-9_-]+")

func operator(format string, args ...any) {
	if url := enroll.FindString(fmt.Sprintf(format, args...)); url != "" {
		_ = os.WriteFile(dir+"/login-url", []byte(url+"\n"), 0600)
	}
}
func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	if err := run(); err != nil {
		slog.Error("controller stopped", "stage", err.Error())
		os.Exit(1)
	}
}
func run() error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var c controller.Config
	data, err := os.ReadFile(etc + "/config_json")
	if err != nil || json.Unmarshal(data, &c) != nil || c.Tailnet == "" {
		return errors.New("configuration")
	}
	cert, err := tls.LoadX509KeyPair(etc+"/client_cert_pem", etc+"/client_key_pem")
	if err != nil {
		return errors.New("controller certificate")
	}
	front, err := tls.LoadX509KeyPair(etc+"/server_cert_pem", etc+"/server_key_pem")
	if err != nil {
		return errors.New("frontend certificate")
	}
	guestPEM, err := os.ReadFile(etc + "/guest_ca_pem")
	if err != nil {
		return errors.New("guest certificate authority")
	}
	hostname, ca, err := c.Startup(guestPEM)
	if err != nil {
		return err
	}
	awsCfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(deployment.Region))
	if err != nil {
		return errors.New("AWS configuration")
	}
	ts := &tsnet.Server{Dir: dir + "/ts", Tailnet: tailcfg.StableTailnetID(c.Tailnet), Hostname: hostname, UserLogf: operator}
	defer ts.Close()
	lc, err := ts.LocalClient()
	if err != nil {
		return errors.New("local tailnet client")
	}
	srv, err := controller.New(c, controller.EC2{Client: ec2.NewFromConfig(awsCfg)}, lc.WhoIs, cert, ca, dir)
	if err != nil {
		return err
	}
	// Keep sampling and honoring a healthy idle guest's sleep policy during
	// tailnet enrollment or reauthentication. No listener, admission or
	// wake is possible until the corporate tailnet is verified.
	if err := srv.UsePolicyFile(etc + "/hibernation.yaml"); err != nil {
		return err
	}
	srv.CheckSSH()
	srv.Run(ctx)
	up, err := ts.Up(ctx)
	if err != nil || up.CurrentTailnet == nil || string(up.CurrentTailnet.StableID) != c.Tailnet {
		return errors.New("tailnet identity")
	}
	_ = os.Remove(dir + "/login-url")
	ln, err := ts.Listen("tcp", ":443")
	if err != nil {
		return errors.New("tailnet listener")
	}
	defer ln.Close()
	// TLS verifies possession of the presented key. Pin the exact expiring leaf
	// to the enrolled peer in the handler, including on every keepalive request.
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert, Certificates: []tls.Certificate{front}, VerifyConnection: srv.VerifyDevice, SessionTicketsDisabled: true, NextProtos: []string{"http/1.1"}}
	server := &http.Server{Handler: srv, ReadHeaderTimeout: 6 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 4096, ErrorLog: log.New(io.Discard, "", 0)}
	var address string
	for _, ip := range up.TailscaleIPs {
		if ip.Is4() {
			address = ip.String() + ":443"
			if err := os.WriteFile(dir+"/address", []byte(address+"\n"), 0600); err != nil {
				return errors.New("address publication")
			}
		}
	}
	stopped := make(chan error, 2)
	if c.Enrollment != nil {
		pin := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: front.Certificate[0]})
		enrollment, err := srv.NewEnrollment(c, "/var/lib/miso-enrollment", address, string(pin))
		if err != nil {
			return err
		}
		// Only this listener accepts as-yet-unknown device certificates. It has
		// no access to any workstation operation, including the SSH upgrade.
		signup, err := ts.Listen("tcp", ":8443")
		if err != nil {
			return errors.New("enrollment listener")
		}
		defer signup.Close()
		handshake := tlsConfig.Clone()
		handshake.VerifyConnection = nil
		api := &http.Server{Handler: enrollment, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0)}
		api.SetKeepAlivesEnabled(false)
		go enrollment.Run(ctx)
		go func() { stopped <- api.Serve(tls.NewListener(netutil.LimitListener(signup, 16), handshake)) }()
	}
	slog.Info("ready", "configured", len(c.Seats))
	go func() { stopped <- server.Serve(tls.NewListener(netutil.LimitListener(ln, 192), tlsConfig)) }()
	<-stopped
	return errors.New("HTTP service")
}
