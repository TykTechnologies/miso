package guest

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/probelabs/miso/internal/deployment"
)

func checkIMDS(c Config) error {
	// Do not trust the instance ID or Region in a misplaced image/backup.
	const addr = "http://169.254.169.254/latest/"
	client := &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	call := func(req *http.Request) ([]byte, error) {
		r, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer r.Body.Close()
		if r.StatusCode != 200 {
			return nil, errors.New("IMDSv2 failed")
		}
		return io.ReadAll(io.LimitReader(r.Body, 8192))
	}
	req, _ := http.NewRequest(http.MethodPut, addr+"api/token", nil)
	req.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "60")
	b, err := call(req)
	if err != nil {
		return err
	}
	req, _ = http.NewRequest(http.MethodGet, addr+"dynamic/instance-identity/document", nil)
	req.Header.Set("X-aws-ec2-metadata-token", string(b))
	doc, err := call(req)
	if err != nil {
		return err
	}
	var identity struct {
		PrivateIP  string `json:"privateIp"`
		InstanceID string `json:"instanceId"`
		Region     string `json:"region"`
	}
	if json.Unmarshal(doc, &identity) != nil || identity.PrivateIP != c.ListenIP || identity.InstanceID != c.InstanceID || identity.Region != c.Region {
		return errors.New("IMDSv2 instance identity mismatch")
	}
	return nil
}

func bootID() (string, error) {
	v, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(v))
	if len(id) != 36 {
		return "", errors.New("boot ID unavailable")
	}
	return id, nil
}

func checkPrivate(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return fmt.Errorf("expected root-only regular file %s", path)
	}
	return nil
}

func Serve() error {
	if err := checkPrivate(configDir + "/config.json"); err != nil {
		return err
	}
	if err := checkPrivate(configDir + "/server.key"); err != nil {
		return err
	}
	data, err := os.ReadFile(configDir + "/config.json")
	if err != nil {
		return err
	}
	c, err := parseConfig(data)
	if err != nil {
		return err
	}
	if err = checkIMDS(c); err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(configDir+"/server.crt", configDir+"/server.key")
	if err != nil {
		return err
	}
	roots, err := os.ReadFile(configDir + "/controller-ca.crt")
	if err != nil {
		return err
	}
	conf, err := serverTLS(cert, roots)
	if err != nil {
		return err
	}
	uid, err := user.Lookup("dev")
	if err != nil {
		return err
	}
	devUID, err := strconv.ParseUint(uid.Uid, 10, 32)
	if err != nil || devUID == 0 {
		return errors.New("expected nonroot dev uid")
	}
	boot, err := bootID()
	if err != nil {
		return err
	}
	lock, err := os.OpenFile("/run/"+deployment.GuestName+"/lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	prior, err := readState(statePath)
	if err != nil {
		return err
	}
	g, err := newGate(c, boot, prior, func(r record) error { return saveState(statePath, r) }, observer(uint32(devUID)), time.Now)
	if err != nil {
		return err
	}
	_ = os.Remove(localPath)
	local, err := net.ListenUnix("unix", &net.UnixAddr{Name: localPath, Net: "unix"})
	if err != nil {
		return err
	}
	defer local.Close()
	if err = os.Chmod(localPath, 0660); err != nil {
		return err
	}
	tcp, err := tls.Listen("tcp4", net.JoinHostPort(c.ListenIP, "9443"), conf)
	if err != nil {
		return err
	}
	defer tcp.Close()
	httpSrv := &http.Server{Handler: api{gate: g, stop: func() outcome { return stopAWS(c) }},
		ReadHeaderTimeout: 4 * time.Second, ReadTimeout: 6 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 4096}
	svc := &localServer{gate: g, devUID: uint32(devUID)}
	done := make(chan error, 2)
	go func() { done <- svc.accept(local) }()
	go func() { done <- httpSrv.Serve(tcp) }()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	log.Printf("guest started auto=%v resume=%s", c.Auto, g.Status().Resume)
	var last string
	for {
		select {
		case err := <-done:
			return err
		case <-ticker.C:
			s := g.Tick()
			if s.Reason != last {
				log.Printf("guest state=%s auto=%v reason=%s jobs=%d sessions=%d", s.State, s.Auto, s.Reason, s.Jobs, s.Sessions)
				last = s.Reason
			}
		}
	}
}
