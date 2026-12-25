package guest

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func sshSessions(paths ...string) (int, error) {
	n := 0
	for _, path := range paths {
		f, err := os.Open(path)
		if err != nil {
			return 0, err
		}
		s := bufio.NewScanner(f)
		header := s.Scan() && strings.Contains(s.Text(), "local_address")
		for s.Scan() {
			fields := strings.Fields(s.Text())
			if len(fields) < 4 {
				header = false
				break
			}
			// ESTABLISHED, SYN and CLOSE_WAIT include control sockets and forwarders.
			if strings.HasSuffix(fields[1], ":0016") && fields[3] != "0A" && fields[3] != "06" && fields[3] != "07" {
				n++
			}
		}
		f.Close()
		if !header || s.Err() != nil {
			return 0, errors.New("ssh sensor unavailable")
		}
	}
	return n, nil
}

// Unknown user processes must veto sleep. systemd's user manager, its PAM
// helper and the D-Bus broker may remain running with linger enabled.
// No user-supplied process arguments or names are exported.
func devWork(uid uint32) (bool, error) {
	procs, err := os.ReadDir("/proc")
	if err != nil {
		return false, err
	}
	for _, p := range procs {
		if _, err := strconv.Atoi(p.Name()); err != nil {
			continue
		}
		path := "/proc/" + p.Name()
		var st syscall.Stat_t
		if err := syscall.Stat(path, &st); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return false, err
		}
		if st.Uid != uid {
			continue
		}
		data, err := os.ReadFile(path + "/comm")
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return false, err
		}
		cg, err := os.ReadFile(path + "/cgroup")
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return false, err
		}
		if !linger(uid, strings.TrimSpace(string(data)), strings.TrimSpace(string(cg))) {
			return true, nil
		}
	}
	return false, nil
}

// AL2023 uses unified cgroups. A process name alone is insufficient evidence
// that an apparent system process belongs to the idle desktop baseline.
func linger(uid uint32, comm, cgroup string) bool {
	id := strconv.FormatUint(uint64(uid), 10)
	base := "0::/user.slice/user-" + id + ".slice/user@" + id + ".service/"
	switch comm {
	case "systemd", "(sd-pam)", "sd-pam":
		return cgroup == base+"init.scope"
	case "dbus-broker", "dbus-broker-lau", "dbus-daemon":
		// AL2023 puts the lingering user bus in session.slice.
		return (comm != "dbus-daemon" && cgroup == base+"session.slice/dbus-broker.service") ||
			cgroup == base+"app.slice/dbus-broker.service" || cgroup == base+"app.slice/dbus.service"
	default:
		return false
	}
}

func mounted() bool {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		col := strings.Fields(s.Text())
		// ProtectSystem=strict makes the mount read-only inside this process.
		// Inspect the underlying filesystem flags, after the separator.
		if len(col) >= 9 && col[4] == "/data" {
			for i := 6; i+3 < len(col); i++ {
				if col[i] == "-" {
					return strings.Contains(","+col[i+3]+",", ",rw,")
				}
			}
		}
	}
	return false
}

func containers() (bool, error) {
	client := http.Client{Timeout: 1500 * time.Millisecond, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", "/var/run/docker.sock")
		},
	}}
	res, err := client.Get("http://localhost/containers/json")
	if err != nil {
		return false, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return false, errors.New("docker health check failed")
	}
	var items []struct{}
	if json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(&items) != nil || items == nil {
		return false, errors.New("docker invalid response")
	}
	return len(items) > 0, nil
}

type cpuStats struct{ total, idle uint64 }

func readCPU() (cpuStats, error) {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return cpuStats{}, err
	}
	line, _, _ := strings.Cut(string(data), "\n")
	t := strings.Fields(line)
	if len(t) < 9 || t[0] != "cpu" {
		return cpuStats{}, errors.New("invalid cpu counters")
	}
	var c cpuStats
	for i, x := range t[1:9] {
		v, err := strconv.ParseUint(x, 10, 64)
		if err != nil {
			return cpuStats{}, err
		}
		c.total += v
		if i == 3 {
			c.idle = v
		}
	}
	return c, nil
}
func readMemory() (float64, bool, error) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, false, err
	}
	return memoryHeadroom(string(data), "/swap", "/var/lib/hibinit-agent/hibernation-enabled")
}

// AL2023 activates /swap inside the ACPI sleep handler. SwapFree is
// normally zero while awake. Check the reserved file and agent marker.
func memoryHeadroom(data, swap, enabled string) (float64, bool, error) {
	var total, avail uint64
	var err error
	for _, l := range strings.Split(data, "\n") {
		t := strings.Fields(l)
		if len(t) < 2 {
			continue
		}
		switch t[0] {
		case "MemTotal:":
			total, err = strconv.ParseUint(t[1], 10, 64)
		case "MemAvailable:":
			avail, err = strconv.ParseUint(t[1], 10, 64)
		}
		if err != nil {
			return 0, false, err
		}
	}
	if total == 0 || avail == 0 || avail >= total {
		return 0, false, errors.New("invalid memory counters")
	}
	file, fileErr := os.Lstat(swap)
	_, markerErr := os.Stat(enabled)
	// The installed AL2023 hibinit-agent accepts up to 16 KiB of swap
	// header variance. MemTotal changed by one page on a real cold boot.
	// Require page alignment and physical allocation, not just a long file.
	ready := false
	if markerErr == nil && fileErr == nil && file.Mode().IsRegular() && file.Size() > 0 {
		st, ok := file.Sys().(*syscall.Stat_t)
		ready = ok && file.Size()%int64(os.Getpagesize()) == 0 &&
			st.Blocks >= file.Size()/512 && uint64(file.Size()/1024)+16 >= total
	}
	return float64(total-avail) * 100 / float64(total), ready, nil
}

func observer(uid uint32) func() Snapshot {
	var prev cpuStats
	var measured time.Time
	var cpu float64
	return func() (s Snapshot) {
		var disk syscall.Statfs_t
		if !mounted() || syscall.Statfs("/data", &disk) != nil || disk.Blocks == 0 {
			return Snapshot{Block: "data_unavailable", Unhealthy: true}
		}
		s.Disk = 100 * float64(disk.Blocks-disk.Bavail) / float64(disk.Blocks)
		sessions, err := sshSessions("/proc/net/tcp", "/proc/net/tcp6")
		if err != nil {
			return Snapshot{Block: "ssh_unknown", Unhealthy: true}
		}
		s.Sessions = sessions
		// Sample memory last, after the potentially slow Docker query.
		defer func() {
			mem, space, err := readMemory()
			s.Memory = mem
			if s.Block == "" && s.Sessions == 0 {
				switch {
				case err != nil:
					s.Block = "memory_unknown"
				case !space:
					s.Block = "swap_low"
				}
			}
		}()
		if time.Since(measured) >= time.Second {
			cur, err := readCPU()
			if err != nil || cur.total <= prev.total || cur.idle < prev.idle || cur.idle-prev.idle > cur.total-prev.total {
				s.Block = "cpu_unknown"
				return s
			}
			if prev.total != 0 {
				cpu = 100 * (1 - float64(cur.idle-prev.idle)/float64(cur.total-prev.total))
			}
			prev, measured = cur, time.Now()
		}
		s.CPU = cpu
		if s.Sessions > 0 {
			return s
		}
		if cpu >= 10 {
			s.Block = "cpu_busy"
			return s
		}
		work, err := devWork(uid)
		switch {
		case err != nil:
			s.Block = "process_unknown"
		case work:
			s.Block = "user_process"
		default:
			running, err := containers()
			if err != nil {
				s.Block = "docker_unknown"
			} else if running {
				s.Block = "container"
			}
		}
		return s
	}
}
