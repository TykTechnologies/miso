package controller

import (
	"crypto/tls"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/TykTechnologies/miso/internal/deployment"
	"tailscale.com/tailcfg"
)

func isolatedPilot() Config {
	return Config{Tailnet: "T", ControllerIP: pilotIP, Enrollment: &EnrollmentConfig{
		Pool:  []PoolSlot{{"miso01", "g1", deployment.TeamNetwork + ".133"}},
		Pilot: &PilotIdentity{Login: deployment.PilotLogin, Node: "node1", UserID: 3},
	}}
}

func TestIsolatedPilotConfiguration(t *testing.T) {
	raw, err := json.Marshal(isolatedPilot())
	if err != nil {
		t.Fatal(err)
	}
	var parsed Config
	if err = json.Unmarshal(raw, &parsed); err != nil || parsed.validate() != nil {
		t.Fatal("valid pilot rejected", err)
	}
	for _, bad := range []string{
		`{"Login":"` + deployment.PilotLogin + `","Node":"node1","UserID":3,"Other":1}`,
		`{"Login":"` + deployment.PilotLogin + `","Node":"node2","Node":"node1","UserID":3}`,
		`{"Login":"` + deployment.PilotLogin + `","node":"node1","UserID":3}`,
		`{"Login":"` + deployment.PilotLogin + `","UserID":3}`,
		`{"Login":"` + deployment.PilotLogin + `","Node":"node1","UserID":"3"}`,
	} {
		var pilot PilotIdentity
		if json.Unmarshal([]byte(bad), &pilot) == nil {
			t.Errorf("accepted invalid identity %s", bad)
		}
	}
	for label, alter := range map[string]func(*Config){
		"old controller": func(c *Config) { c.ControllerIP = primaryIP },
		"no pilot":       func(c *Config) { c.Enrollment.Pilot = nil },
		"fixed seat":     func(c *Config) { c.Seats = []Seat{{}} },
		"extra slot": func(c *Config) {
			c.Enrollment.Pool = append(c.Enrollment.Pool, PoolSlot{"miso02", "g1", deployment.TeamNetwork + ".134"})
		},
		"wrong slot":       func(c *Config) { c.Enrollment.Pool[0].Slot = "pilot01" },
		"wrong generation": func(c *Config) { c.Enrollment.Pool[0].Generation = "g2" },
		"wrong address":    func(c *Config) { c.Enrollment.Pool[0].IP = deployment.PrimaryNetwork + ".133" },
		"no tailnet":       func(c *Config) { c.Tailnet = "" },
		"wrong login":      func(c *Config) { c.Enrollment.Pilot.Login = "someone@" + deployment.Domain },
		"missing node":     func(c *Config) { c.Enrollment.Pilot.Node = "" },
		"whitespace":       func(c *Config) { c.Enrollment.Pilot.Node = " node1 " },
		"invalid user":     func(c *Config) { c.Enrollment.Pilot.UserID = 0 },
	} {
		c := isolatedPilot()
		alter(&c)
		if c.validate() == nil {
			t.Error("accepted", label)
		}
	}
}

func TestIsolatedPilotEnrollment(t *testing.T) {
	t.Setenv(deployment.OTLPEnv, "")
	base, _, cloud, _, peer := fixture(t)
	cfg := isolatedPilot()
	exchange := t.TempDir()
	for _, part := range []string{"requests", "ready"} {
		if err := os.Mkdir(filepath.Join(exchange, part), 0700); err != nil {
			t.Fatal(err)
		}
	}
	start := func(c Config) (*Enrollment, error) {
		svc, err := New(c, cloud, base.who, tls.Certificate{}, nil, t.TempDir())
		if err != nil {
			return nil, err
		}
		return svc.NewEnrollment(c, exchange, "100.68.90.1:443", "controller-identity")
	}
	e, err := start(cfg)
	if err != nil {
		t.Fatal(err)
	}
	d, state := signupDevice(t)
	check := func(want int) {
		t.Helper()
		if got := signup(e, d, state); got.Code != want {
			t.Fatalf("got %d want %d", got.Code, want)
		}
	}
	// Even an employee with the shared capability must match the pilot tuple.
	peer.CapMap = tailcfg.PeerCapMap{enrollmentCapability: nil}
	check(403)
	peer.UserProfile.LoginName = deployment.PilotLogin
	peer.Node.StableID = "node2"
	check(403)
	peer.Node.StableID = "node1"
	peer.UserProfile.ID = 4
	peer.Node.User = 4
	check(403)
	if len(e.claims) != 0 {
		t.Fatal("unauthorized user reserved pilot")
	}
	peer.UserProfile.ID = 3
	peer.Node.User = 3
	peer.CapMap = nil
	check(202)
	slot := e.claims["miso01"].Seat
	seat := Seat{Slot: slot.Slot, Generation: slot.Generation, IP: slot.IP, Size: slot.Size, Owner: slot.Owner, Login: slot.Login, Node: slot.Node, UserID: slot.UserID, Instance: "i-00000000000000002", DeviceSHA256: certificateID(state)}
	pin := fleetPin(t, seat, nil)
	wrong := seat
	wrong.Node = "node2"
	if err := e.service.AddSeat(t.Context(), wrong, pin); err == nil || cloud.stateCalls != 0 {
		t.Fatal("foreign seat reached admission")
	}
	drift := isolatedPilot()
	drift.Enrollment.Pilot.Node = "node2"
	if _, err := start(drift); err == nil {
		t.Fatal("foreign reservation recovered")
	}
	host, _ := signupDevice(t)
	result, _ := json.Marshal(provisioned{seat, host.SSH, pin})
	if err := publishRecord(filepath.Join(e.ready, seat.Slot+".json"), result, false); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		e.Reconcile(t.Context())
		check(200)
		if len(e.service.Seats()) != 1 || cloud.starts != 0 {
			t.Fatal("incorrect admission")
		}
		if got := post(e.service, state, "create", current); got.Code != 200 {
			t.Fatal("control denied", got.Code)
		}
		m := e.service.lookup(state)
		authorized := func() bool { return m.allows(t.Context(), base.who, "100.70.0.1:2323", state) }
		if !authorized() {
			t.Fatal("active session denied")
		}
		peer.CapMap = tailcfg.PeerCapMap{enrollmentCapability: nil}
		peer.Node.StableID = "node2"
		if authorized() || post(e.service, state, "create", current).Code != 403 {
			t.Fatal("stale identity remained authorized")
		}
		check(403)
		peer.Node.StableID = "node1"
		peer.UserProfile.LoginName = "other@" + deployment.Domain
		if authorized() {
			t.Fatal("different login authorized")
		}
		peer.UserProfile.LoginName = deployment.PilotLogin
		peer.UserProfile.ID = 8
		peer.Node.User = 8
		if authorized() {
			t.Fatal("different user authorized")
		}
		peer.UserProfile.ID = 3
		peer.Node.User = 3
		peer.CapMap = nil
		e, err = start(cfg)
		if err != nil {
			t.Fatal(err)
		}
	}
}
