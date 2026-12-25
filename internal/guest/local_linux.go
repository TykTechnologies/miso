package guest

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/TykTechnologies/miso/internal/deployment"
)

type localServer struct {
	gate    *Gate
	devUID  uint32
	sleepMu sync.Mutex
	before  time.Duration
	valid   bool
}
type request struct {
	Action   string
	Argument string
}

// /proc/uptime includes suspended time. Go's Linux monotonic clock does not.
// A post-hook also runs after a failed hibernate, so require a discontinuity.
func elapsedSinceSuspend() (time.Duration, error) {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, err
	}
	u, _, _ := strings.Cut(string(b), " ")
	s, err := strconv.ParseFloat(u, 64)
	if err != nil {
		return 0, err
	}
	return time.Duration(s*float64(time.Second)) - time.Since(processStart), nil
}

var processStart = time.Now()

func (s *localServer) hook(pre bool) error {
	s.sleepMu.Lock()
	defer s.sleepMu.Unlock()
	prepared := s.valid
	s.valid = false
	at, err := elapsedSinceSuspend()
	if err != nil {
		return err
	}
	if pre {
		s.before = at
		s.valid = s.gate.Prepare() == nil
		if !s.valid {
			return ErrBusy
		}
		return nil
	}
	boot, err := bootID()
	if err != nil {
		return err
	}
	slept := prepared && at-s.before >= time.Second
	err = s.gate.Resume(boot, slept)
	log.Printf("guest resume verified=%v", err == nil)
	return err
}

func (s *localServer) accept(l *net.UnixListener) error {
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return err
		}
		go s.handle(c)
	}
}

func peer(c *net.UnixConn) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, credErr
	}
	return cred.Uid, nil
}

func (s *localServer) handle(c *net.UnixConn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(7 * time.Second))
	uid, err := peer(c)
	if err != nil {
		return
	}
	var r request
	if err = json.NewDecoder(io.LimitReader(c, 1024)).Decode(&r); err != nil {
		return
	}
	if r.Action == "job" && uid == s.devUID {
		done, err := s.gate.BeginJob()
		if err != nil {
			return
		}
		defer done()
		if _, err = c.Write([]byte{1}); err != nil {
			return
		}
		_ = c.SetDeadline(time.Time{})
		var buf [1]byte
		_, _ = c.Read(buf[:])
		return
	}
	if uid != 0 {
		return
	}
	switch r.Action {
	case "account":
		err = s.gate.AdmitSSH(r.Argument)
	case "pre", "post":
		err = s.hook(r.Action == "pre")
	case "recover":
		err = s.gate.recover(r.Argument)
	case "rearm":
		err = s.gate.rearm(r.Argument)
	default:
		return
	}
	if err == nil {
		_, _ = c.Write([]byte{1})
	}
}

// Operator-only break glass after independently confirming EC2 remained running
// and no cloud request is outstanding. A fresh arm is always a separate action.
func (g *Gate) recover(id string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if id != g.cfg.InstanceID || !g.rec.Draining || g.uncertain || (g.rec.Disarmed == "" && g.now().Sub(g.drainingSince) <= 10*time.Minute) {
		return ErrBusy
	}
	log.Print("operator confirmed running instance; clearing fence, automated sleep disabled")
	g.rec.Epoch = token()
	g.rec.Draining = false
	g.rec.Disarmed = "operator_recovered"
	g.sleepPrepared = false
	g.device = ""
	g.wakeUntil = g.now().Add(wakeGrace)
	g.activity(g.now())
	return g.saveLocked()
}

// This only re-enables a previously armed assignment. Require a fresh
// healthy sample and restart the complete observation window after repair.
func (g *Gate) rearm(id string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if id != g.cfg.InstanceID || !g.cfg.Auto || g.rec.Draining || g.uncertain || g.rec.Disarmed == "" {
		return ErrBusy
	}
	st := g.sample()
	if st.State != "ready" || st.Reason != g.rec.Disarmed {
		return ErrBusy
	}
	g.rec.Disarmed = ""
	g.rec.Epoch = token()
	g.wakeUntil = g.now().Add(wakeGrace)
	g.activity(g.now())
	if err := g.saveLocked(); err != nil {
		return err
	}
	log.Print("operator rearmed hibernation after recovery")
	return nil
}

func openLocal(r request) (net.Conn, error) {
	c, err := net.DialTimeout("unix", localPath, 2*time.Second)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	if err = json.NewEncoder(c).Encode(r); err != nil {
		c.Close()
		return nil, err
	}
	var reply [1]byte
	if _, err = io.ReadFull(c, reply[:]); err != nil || reply[0] != 1 {
		c.Close()
		return nil, ErrBusy
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

func Local(action, arg string) error {
	c, err := openLocal(request{Action: action, Argument: arg})
	if err != nil {
		return err
	}
	return c.Close()
}

// Run starts a detached transient unit in the developer's user manager.
// Arguments do not pass through a shell, the root daemon or its event log.
func Run(args []string) error {
	if len(args) == 0 || os.Geteuid() == 0 {
		return errors.New("expected developer command")
	}
	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	logs := filepath.Join(home, ".local", "state", deployment.JobPrefix+"s")
	if err = os.MkdirAll(logs, 0700); err != nil {
		return err
	}
	unit := deployment.JobPrefix + "-" + token()[:16]
	file := filepath.Join(logs, unit+".log")
	cmdArgs := []string{"--user", "--quiet", "--collect", "--unit=" + unit, "--description=Supervised development task", "--working-directory=" + dir,
		"--property=Type=exec", "--property=ExitType=cgroup", "--property=UMask=0077", "--property=StandardOutput=append:" + file,
		"--property=StandardError=inherit", "--", "/usr/local/bin/" + deployment.GuestName, "supervise"}
	cmd := exec.Command("/usr/bin/systemd-run", append(cmdArgs, args...)...)
	cmd.Stderr = os.Stderr
	if err = cmd.Run(); err != nil {
		return err
	}
	fmt.Println(unit, file)
	return nil
}

func Supervise(args []string) error {
	if len(args) == 0 || os.Geteuid() == 0 {
		return errors.New("expected developer command")
	}
	c, err := openLocal(request{Action: "job"})
	if err != nil {
		return err
	}
	defer c.Close()
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	err = cmd.Run()
	if err == nil {
		fmt.Println("Job completed")
	} else {
		fmt.Println("Job failed")
	}
	return err
}
