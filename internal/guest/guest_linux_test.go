package guest

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TykTechnologies/miso/internal/deployment"
)

func TestCloudErrorClassification(t *testing.T) {
	for _, tc := range []struct {
		text string
		err  error
		want outcome
	}{
		{"", nil, accepted},
		{"An error occurred (UnauthorizedOperation) when calling the StopInstances operation: denied", errors.New("AWS"), rejected},
		{"An error occurred (RequestTimeout) when calling the StopInstances operation: timeout", context.DeadlineExceeded, ambiguous},
		{"An error occurred (InternalError) when calling the StopInstances operation: server", errors.New("AWS"), ambiguous},
	} {
		if got := classifyStop([]byte(tc.text), tc.err); got != tc.want {
			t.Fatal(got)
		}
	}
}

func TestLinuxObservers(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tcp")
	if _, err := sshSessions(p); err == nil {
		t.Fatal("missing socket table")
	}
	for _, bad := range []string{"", "sl local_address\ntruncated\n"} {
		os.WriteFile(p, []byte(bad), 0600)
		if _, err := sshSessions(p); err == nil {
			t.Fatal("malformed socket table")
		}
	}
	os.WriteFile(p, []byte("sl local_address rem_address st\n0: 00000000:0016 00000000:0000 0A\n1: 0100007F:0016 0100007F:122A 01\n"), 0600)
	if v, err := sshSessions(p); v != 1 || err != nil {
		t.Fatal(v, err)
	}
	if _, _, err := readMemory(); err != nil {
		t.Fatal(err)
	}
	if _, err := readCPU(); err != nil {
		t.Fatal(err)
	}
	if _, err := bootID(); err != nil {
		t.Fatal(err)
	}
	if _, err := elapsedSinceSuspend(); err != nil {
		t.Fatal(err)
	}
}

func TestLocalRecovery(t *testing.T) {
	x := simulated(t)
	epoch := x.drain(t)
	x.Outcome(epoch, ambiguous)
	if x.recover("i-00000000000000002") == nil {
		t.Fatal("wrong instance")
	}
	if err := x.recover(x.cfg.InstanceID); err != nil {
		t.Fatal(err)
	}
	if s := x.Status(); s.State != "ready" || s.Auto || s.Reason != "operator_recovered" {
		t.Fatal(s)
	}
}

// Only run in the throwaway Amazon Linux container from packaging/guest/test-in-container.sh.
// Uses real sshd + PAM in a loopback network with a synthetic identity and no AWS access.
func TestDisposableSSHD(t *testing.T) {
	if os.Getenv("MISO_GUEST_SMOKE") != "1" {
		t.Skip("requires disposable container")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("refusing on host")
	}
	dev, err := user.Lookup("dev")
	if err != nil {
		t.Fatal(err)
	}
	uid, err := strconv.ParseUint(dev.Uid, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := parseConfig([]byte(configJSON))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ControllerIP = "127.0.0.1" // loopback-only fixture
	g, err := newGate(cfg, "boot1", nil, func(record) error { return nil }, func() Snapshot {
		n, err := sshSessions("/proc/net/tcp", "/proc/net/tcp6")
		return Snapshot{Memory: 10, Sessions: n, Unhealthy: err != nil}
	}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: localPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err = os.Chmod(localPath, 0660); err != nil {
		t.Fatal(err)
	}
	if err = os.Chown(localPath, 0, int(uid)); err != nil {
		t.Fatal(err)
	}
	s := localServer{gate: g, devUID: uint32(uid)}
	go s.accept(l)
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	sshd := exec.CommandContext(ctx, "/usr/sbin/sshd", "-D", "-e", "-o", "UnusedConnectionTimeout=3s")
	sshd.Stderr = os.Stderr
	if err = sshd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { sshd.Process.Kill(); sshd.Wait() }()
	for i := 0; i < 70; i++ {
		c, err := net.DialTimeout("tcp", "127.0.0.1:22", time.Second)
		if err == nil {
			c.Close()
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	control := filepath.Join(t.TempDir(), "mux")
	ssh := func(extra ...string) *exec.Cmd {
		args := []string{"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=/root/hosts", "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-i", "/root/dummy", "-S", control}
		return exec.CommandContext(ctx, "/usr/bin/ssh", append(args, extra...)...)
	}
	if err := ssh("dev@127.0.0.1", "true").Run(); err == nil {
		t.Fatal("admitted without reservation")
	}
	if _, err = g.Attach("127.0.0.1", 90); err != nil {
		t.Fatal(err)
	}
	out, err := ssh("dev@127.0.0.1", "id -un").CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "dev" {
		t.Fatalf("SSH exec failed: %s (%v)", out, err)
	}
	if b, err := ssh("-M", "-N", "-f", "dev@127.0.0.1").CombinedOutput(); err != nil {
		t.Fatalf("ControlMaster: %s (%v)", b, err)
	}
	if g.Status().Sessions == 0 {
		t.Fatal("forward-only transport missed")
	}
	if b, err := ssh("dev@127.0.0.1", "true").CombinedOutput(); err != nil {
		t.Fatalf("mux: %s (%v)", b, err)
	}
	// Keep the master busy first with a quiet session and then with only a
	// forwarding channel. Neither should expire. Only the empty mux is idle.
	if b, err := ssh("dev@127.0.0.1", "sleep 5; echo awake").CombinedOutput(); err != nil || string(b) != "awake\n" {
		t.Fatalf("quiet session interrupted: %s (%v)", b, err)
	}
	upstream, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		conn, err := upstream.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
			conn.Write([]byte("forwarded"))
		}
	}()
	forward := ssh("-W", upstream.Addr().String(), "dev@127.0.0.1")
	in, err := forward.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	outPipe, err := forward.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := forward.Start(); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, len("forwarded"))
	_, readErr := io.ReadFull(outPipe, b)
	in.Close()
	if err := forward.Wait(); err != nil || readErr != nil || string(b) != "forwarded" {
		t.Fatalf("quiet forward interrupted: %q (%v, %v)", b, err, readErr)
	}
	if err := ssh("-O", "check", "dev@127.0.0.1").Run(); err != nil {
		t.Fatal("master was lost while channels were active")
	}
	for deadline := time.Now().Add(7 * time.Second); g.Status().Sessions > 0; {
		if time.Now().After(deadline) {
			t.Fatal("empty master still blocks hibernation")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err := ssh("-O", "check", "dev@127.0.0.1").Run(); err == nil {
		t.Fatal("empty master remained connected")
	}
	if err := exec.CommandContext(ctx, "/usr/sbin/runuser", "-u", "dev", "--", "/usr/local/bin/"+deployment.GuestName, "sleep-hook", "pre").Run(); err == nil {
		t.Fatal("user invoked root hook")
	}
	job := exec.CommandContext(ctx, "/usr/sbin/runuser", "-u", "dev", "--", "/usr/local/bin/"+deployment.GuestName, "supervise", "sleep", "1")
	job.Stderr = os.Stderr
	if err = job.Start(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 30 && g.Status().Jobs != 1; i++ {
		time.Sleep(25 * time.Millisecond)
	}
	if g.Status().Jobs != 1 {
		t.Fatal("supervised job admission failed")
	}
	if err = job.Wait(); err != nil {
		t.Fatal(err)
	}
	g.mu.Lock()
	g.rec.Draining = true
	g.mu.Unlock()
	if err := ssh("dev@127.0.0.1", "true").Run(); err == nil {
		t.Fatal("admitted while draining")
	}
}

func TestRearm(t *testing.T) {
	x := simulated(t)
	id := x.cfg.InstanceID
	epoch := x.drain(t)
	if x.rearm(id) == nil || x.recover(id) == nil {
		t.Fatal("unfenced active request")
	}
	x.Outcome(epoch, ambiguous)
	if x.rearm(id) == nil {
		t.Fatal("rearmed ambiguous stop")
	}
	if err := x.recover(id); err != nil {
		t.Fatal(err)
	}
	x.cfg.Auto = false
	if x.rearm(id) == nil {
		t.Fatal("overrode assignment")
	}
	x.cfg.Auto = true
	x.obs = Snapshot{Block: "cpu_unknown"}
	if x.rearm(id) == nil {
		t.Fatal("ignored missing signal")
	}
	x.obs = Snapshot{Memory: 10}
	if x.rearm(id+"wrong") == nil {
		t.Fatal("rearmed wrong instance")
	}
	if err := x.rearm(id); err != nil {
		t.Fatal(err)
	}
	if st := x.Status(); !st.Auto || st.Reason != "wake_grace" || st.Nonce != "" {
		t.Fatal(st)
	}
	x.drain(t)
}
func TestLinger(t *testing.T) {
	const base = "0::/user.slice/user-23001.slice/user@23001.service/"
	if !linger(23001, "systemd", base+"init.scope") || !linger(23001, "dbus-broker-lau", base+"app.slice/dbus-broker.service") {
		t.Fatal("idle desktop counted as work")
	}
	for _, comm := range []string{"dbus-broker-lau", "dbus-broker"} {
		if !linger(23001, comm, base+"session.slice/dbus-broker.service") ||
			linger(23001, comm, base+"session.slice/job.service") ||
			linger(23001, comm, base+"session.slice/dbus-broker.service/sub") ||
			linger(23002, comm, base+"session.slice/dbus-broker.service") {
			t.Fatal("unexpected AL2023 broker match", comm)
		}
	}
	if linger(23001, "node", base+"session.slice/dbus-broker.service") ||
		linger(23001, "dbus-daemon", base+"session.slice/dbus-broker.service") ||
		linger(23001, "systemd", base+"app.slice/custom.service") || linger(23001, "dbus-broker", base+"init.scope") || linger(23001, "dev", base+"init.scope") || linger(101, "systemd", base+"init.scope") {
		t.Fatal("unsafe process exemption")
	}
}
func TestAWSProxy(t *testing.T) {
	c := Config{ListenIP: deployment.PrimaryNetwork + ".138"}
	const valid = "http://" + deployment.PrimaryNetwork + ".52:3128"
	t.Setenv("AWS_PROFILE", "untrusted")
	for _, p := range []string{"", valid} {
		env, err := awsEnv(c, p)
		if err != nil {
			t.Fatal(err)
		}
		all := strings.Join(env, "\n")
		if !strings.Contains(all, "AWS_MAX_ATTEMPTS=1") || strings.Contains(all, "untrusted") || strings.Contains(all, "HTTPS_PROXY="+valid) != (p != "") || strings.Contains(all, "NO_PROXY=169.254.169.254,") != (p != "") {
			t.Fatal(all)
		}
	}
	for _, p := range []string{"http://localhost:3128", "http://" + deployment.PrimaryNetwork + ".51:3128", valid + "@example.invalid"} {
		if _, err := awsEnv(c, p); err == nil {
			t.Fatal(p)
		}
	}
}

func TestSleepHooks(t *testing.T) {
	x := simulated(t)
	boot, err := bootID()
	if err != nil {
		t.Fatal(err)
	}
	x.rec.BootID = boot
	svc := localServer{gate: x.Gate}
	if svc.hook(true) == nil {
		t.Fatal("pre before drain")
	}
	x.drain(t)
	if err = svc.hook(true); err != nil {
		t.Fatal(err)
	}
	if svc.hook(false) == nil || svc.hook(false) == nil {
		t.Fatal("accepted hot return")
	}
	if err = svc.hook(true); err != nil {
		t.Fatal(err)
	}
	svc.before -= 2 * time.Minute // simulate kernel BOOTTIME advancing across actual sleep
	if err = svc.hook(false); err != nil {
		t.Fatal(err)
	}
	if st := x.Status(); st.Resume != "warm" || st.State != "ready" || st.Auto {
		t.Fatal(st)
	}
}

func TestMemoryHeadroom(t *testing.T) {
	const normal = "MemTotal: 1000 kB\nMemAvailable: 600 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n"
	dir := t.TempDir()
	swap, marker := filepath.Join(dir, "swap"), filepath.Join(dir, "ready")
	check := func(want bool) {
		t.Helper()
		mem, ready, err := memoryHeadroom(normal, swap, marker)
		if mem != 40 || ready != want || err != nil {
			t.Fatal(mem, ready, err)
		}
	}
	check(false)
	if err := os.WriteFile(swap, make([]byte, 1000*1024), 0600); err != nil {
		t.Fatal(err)
	}
	check(false)
	if err := os.WriteFile(marker, nil, 0600); err != nil {
		t.Fatal(err)
	}
	check(true)
	if err := os.Truncate(swap, 999*1024); err != nil {
		t.Fatal(err)
	}
	check(false) // unaligned but within the tolerance
	for _, kb := range []int{996, 984, 980} {
		if err := os.Truncate(swap, int64(kb)*1024); err != nil {
			t.Fatal(err)
		}
		check(kb >= 984)
	}
	if err := os.Truncate(swap, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(swap, 1000*1024); err != nil {
		t.Fatal(err)
	}
	check(false) // sparse
	for _, sample := range []string{"", "MemTotal: 0", "MemTotal: 50\nMemAvailable: 100", "MemTotal: oops"} {
		if _, _, err := memoryHeadroom(sample, swap, marker); err == nil {
			t.Fatal("accepted invalid telemetry")
		}
	}
}
