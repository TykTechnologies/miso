package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
)

// Keep text and agent discovery together. Help must work before enrollment
// without reading a configuration file, contacting Keychain or opening SSH.
type commandHelp struct {
	Path     string            `json:"command"`
	Syntax   string            `json:"usage"`
	Summary  string            `json:"summary"`
	Effects  []string          `json:"effects"`
	Requires string            `json:"requires"`
	Output   string            `json:"output"`
	Flags    map[string]string `json:"flags,omitempty"`
	Examples []string          `json:"examples"`
	Notes    string            `json:"notes,omitempty"`
}

const assigned = "Enrolled Mac connected to company Tailscale."
const readyVM = "Running workstation on company Tailscale. Use miso open --wait first if asleep."
const stateOutput = "JSON with power, guest, size and optional policy and resize fields."
const localPrefs = "Local preferences at ~/.config/miso/" + preferencesFileName + ". No controller connection required."

const orgDirectory = "Operator workspace, default ~/miso-operator."

var commands = []commandHelp{
	{
		Path:     "status",
		Syntax:   "status",
		Summary:  "Check power and readiness without waking the machine.",
		Requires: assigned,
		Effects:  []string{"read"},
		Output:   stateOutput,
		Examples: []string{"status"},
		Notes:    "Check power=running and guest.state=ready before running commands. After a cold boot, check previous work before retrying.",
	},
	{
		Path:     "machine discover",
		Syntax:   "machine discover",
		Summary:  "Inspect a visible controller without enrolling, writing a pin or waking a VM.",
		Requires: "Tailscale and a reachable Miso enrollment listener on port 8443.",
		Effects:  []string{"read"},
		Output:   "JSON with the active identity, tailnet, controller, tag status and certificate SHA-256.",
		Examples: []string{"machine discover"},
		Notes:    "Shows the active tailnet candidate, which may differ from your assignment. Discovery does not authorize trust. Verify the fingerprint and stable tailnet ID with your operator.",
	},
	{
		Path:     "machine create",
		Syntax:   "machine create [--trust=managed | --trust=tailnet --tailnet=ID]",
		Summary:  "Request your first standard VM or resume an interrupted enrollment.",
		Requires: "Company Tailscale and capacity. Uses managed pins first, otherwise prompts on first discovery.",
		Flags: map[string]string{
			"--trust=managed": "Require an installed or bundled controller pin. Never discover.",
			"--trust=tailnet": "First use without a prompt. Requires a single tag:miso-controller peer and --tailnet=ID.",
			"--tailnet":       "Stable ID approved independently by the operator. Never infer this from discovery output.",
		},
		Effects:  []string{"enrollment", "local-write", "may-create-billable-vm"},
		Output:   "Enrollment instructions or assignment status.",
		Examples: []string{"machine create", "machine create --trust=managed", "machine create --trust=tailnet --tailnet=EXAMPLE_ID"},
		Notes:    "First use can create a billable VM. Connect with miso ssh. Interactive setup offers an optional ssh miso shortcut and leaves existing SSH configs untouched. Keep the CLI running while waiting. Retry on the same Mac. Repeating with an existing assignment checks that VM and leaves its power state unchanged. No AWS login or machine ID is needed.",
	},
	{
		Path:     "open",
		Syntax:   "open [MODE] [--session NAME]",
		Summary:  "Open a shell or editor, waking the VM if needed. Interactive open can also enroll your Mac.",
		Requires: "Company Tailscale. First enrollment requires an interactive miso open or miso open --ssh. Other modes require an existing assignment.",
		Effects:  []string{"enrollment", "may-create-billable-vm", "may-start-billing", "sync-preferences", "local-write"},
		Output:   "--wait prints readiness JSON. --for-claude-desktop prints the SSH alias. Other modes are interactive.",
		Flags: map[string]string{
			"--wait":               "Agent mode. Wait up to nine minutes for readiness without opening a shell.",
			"--ssh":                "Open an interactive SSH shell.",
			"--vscode":             "Open /data/work in local VS Code with Remote SSH.",
			"--orca":               "Open Orca and print the SSH target to select.",
			"--claude":             "Open Claude Desktop and print the SSH target to select.",
			"--for-claude-desktop": "Print just the SSH target after the VM is ready.",
			"--herdr":              "Run the local Herdr client against this VM.",
			"--herdr-ssh":          "Run Herdr on the VM. Requires an interactive terminal.",
			"--session NAME":       "Only with a Herdr mode. Use 1–24 lowercase letters, digits or hyphens, starting with a letter or digit.",
		},
		Examples: []string{"open", "open --wait", "open --ssh", "open --herdr-ssh --session build"},
		Notes:    "On first use, verify the controller before approving a billable VM. Repeat on this Mac to resume. Scripts must enroll explicitly using machine create. Waking starts compute charges. Choose one mode. Default is your configured editor or SSH. Editor modes require the pinned SSH profile in your SSH config. Local hibernation preferences sync before wake.",
	},
	{
		Path:     "ssh",
		Syntax:   "ssh [-- PROGRAM [ARG ...]]",
		Summary:  "Connect to your assigned VM or run a remote command. SSH wakes a sleeping VM by default.",
		Requires: assigned,
		Effects:  []string{"remote-execution", "may-start-billing", "local-write"},
		Output:   "Interactive shell or remote stdout and stderr. Connection failures can return 255.",
		Flags:    map[string]string{"--": "Separate a remote program and its arguments from Miso options."},
		Examples: []string{"ssh", "ssh -- pwd", "ssh -- git -C /data/work/project status", "ssh -- go -C /data/work/project test ./..."},
		Notes:    "No SSH alias required. ssh.auto_wake is always by default, including IDE reconnects. Set ask to require a foreground prompt or never to require an explicit open. SSH cannot create a VM. Arguments are passed literally. Check results before retrying writes.",
	},
	{
		Path:     "share",
		Syntax:   "share PORT [--http]",
		Summary:  "Share a running HTTP app with colleagues over Tailscale until Ctrl+C.",
		Requires: readyVM + " Requires MagicDNS and an unused Tailscale Serve configuration. HTTPS on 443 is the default.",
		Effects:  []string{"temporary-network-share", "keeps-awake"},
		Output:   "Private URL on stdout. Keep this process running.",
		Flags:    map[string]string{"--http": "Use HTTP on tailnet port 8080 when the company has no HTTPS certificates. Browser traffic uses the encrypted tailnet without browser TLS."},
		Examples: []string{"share 3000", "share 3000 --http"},
		Notes:    "PORT is a decimal number from 1 to 65535 on the VM's 127.0.0.1. Colleagues on the same company domain with network access can send requests to the app. Share only safe previews with user approval. Your Mac must stay connected. Ctrl+C stops forwarding. Stop the app separately in its own terminal.",
	},
	{
		Path:     "hold",
		Syntax:   "hold DURATION",
		Summary:  "Keep a running VM awake temporarily for work that might appear idle.",
		Requires: readyVM,
		Effects:  []string{"extends-running-time"},
		Output:   stateOutput,
		Examples: []string{"hold 45m", "hold 2h"},
		Notes:    "Use whole seconds from 1s through 4h. Company limits may be lower. Check miso config show --effective. This can increase cost.",
	},
	{
		Path:     "machine resize",
		Syntax:   "machine resize --size SIZE",
		Summary:  "Request a size change for operator review.",
		Requires: assigned,
		Effects:  []string{"submit-resize-request"},
		Output:   stateOutput,
		Flags:    map[string]string{"--size SIZE": "Required. Choose standard for everyday use, memory for RAM-heavy builds, or large for more CPU and RAM."},
		Examples: []string{"machine resize --size memory"},
		Notes:    "No immediate hardware change. Selecting your current size withdraws your pending request. Check size and requested_size in miso status. Larger machines can cost more.",
	},
	{
		Path:     "machine hibernate",
		Syntax:   "machine hibernate",
		Summary:  "Request sleep after work and SSH sessions have stopped.",
		Requires: assigned,
		Effects:  []string{"may-hibernate"},
		Output:   stateOutput,
		Examples: []string{"machine hibernate", "hibernate"},
		Notes:    "Stop previews and close sessions first. Recent SSH activity may delay sleep. Poll miso status until power=stopped. Disk charges continue. Resume with miso open --wait.",
	},
	{
		Path:     "hibernate",
		Syntax:   "hibernate",
		Summary:  "Short form of miso machine hibernate.",
		Requires: assigned,
		Effects:  []string{"may-hibernate"},
		Output:   stateOutput,
		Examples: []string{"hibernate"},
		Notes:    "Stop previews and close sessions first. Recent SSH activity may delay sleep. Poll miso status until power=stopped. Disk charges continue.",
	},
	{
		Path:     "config show",
		Syntax:   "config show [--effective]",
		Summary:  "Inspect local preferences or check the controller's active policy.",
		Requires: localPrefs + " The effective policy requires enrollment and company Tailscale.",
		Effects:  []string{"read"},
		Output:   "Local YAML or a message when unset. Effective settings are plain text.",
		Flags:    map[string]string{"--effective": "Read the applied timeout, grace period, source and company limits without waking the VM."},
		Examples: []string{"config show", "config show --effective"},
	},
	{
		Path:     "config set",
		Syntax:   "config set idle-timeout DURATION | config set ssh.auto_wake always|ask|never",
		Summary:  "Change your local idle timeout or SSH wake policy.",
		Requires: localPrefs,
		Effects:  []string{"local-write"},
		Output:   "Validation and sync guidance.",
		Examples: []string{"config set idle-timeout 45m", "config set ssh.auto_wake ask", "config set ssh.auto_wake never", "config set ssh.auto_wake always"},
		Notes:    "SSH wake applies immediately on this Mac. Default always includes background reconnects. Ask requires a terminal. Never leaves stopped VMs asleep. For idle timeouts use whole seconds from 15m through 4h. The key hibernation.idle_timeout is also accepted. Run miso config sync to apply within company limits.",
	},
	{
		Path:     "config edit",
		Syntax:   "config edit",
		Summary:  "Edit your local editor choice and hibernation schedule.",
		Requires: localPrefs,
		Effects:  []string{"interactive", "local-write"},
		Output:   "Validates the edited YAML before saving.",
		Examples: []string{"config edit"},
		Notes:    "Uses VISUAL, EDITOR or /usr/bin/vi. Set editor to ssh, vscode, orca or herdr. Use hibernation: {} to clear personal overrides on the next sync. For automation use miso config set idle-timeout.",
	},
	{
		Path:     "config validate",
		Syntax:   "config validate",
		Summary:  "Check local YAML without applying it.",
		Requires: localPrefs,
		Effects:  []string{"read"},
		Output:   "Validation result or a message when no file exists.",
		Examples: []string{"config validate"},
		Notes:    "The controller checks company limits during sync.",
	},
	{
		Path:     "config sync",
		Syntax:   "config sync",
		Summary:  "Apply local hibernation settings without waking your VM.",
		Requires: assigned + " Requires a local hibernation section.",
		Effects:  []string{"change-remote-policy"},
		Output:   "Effective idle policy in plain text.",
		Examples: []string{"config sync"},
		Notes:    "Only hibernation settings are sent. Check the result with miso config show --effective.",
	},
	{
		Path:     "login",
		Syntax:   "login [--config FILE | --renew | --install-key]",
		Summary:  "Prepare manual enrollment, check login or renew a device certificate.",
		Requires: "Mac with Keychain. Imported assignments require a trusted operator. Status requires company Tailscale.",
		Effects:  []string{"enrollment", "local-write"},
		Output:   "Enrollment or renewal instructions, or status JSON when enrolled.",
		Flags:    map[string]string{"--config FILE": "Import the operator-verified assignment file for this Mac.", "--renew": "Prepare certificate renewal for operator activation.", "--install-key": "Operator only. Read a device key from a trusted non-interactive pipe. Never pass secrets in arguments."},
		Examples: []string{"login", "login --config client.json", "login --renew"},
		Notes:    "On an enrolled Mac, login prepares the optional ssh miso profile. If the host name is free, put Include ~/.miso/ssh-config first in ~/.ssh/config. For self-service use miso machine create. Never send private keys to a person or agent.",
	},
	{
		Path:     "org init",
		Syntax:   "org init (--account ID --operator EMAIL --primary CIDR --team CIDR | --profile FILE) [--dir DIR]",
		Summary:  "Prepare a private AWS deployment workspace from this installed version.",
		Requires: "Versioned public Go install, Go on PATH and a new directory. No AWS credentials required.",
		Effects:  []string{"local-write", "may-download-module"},
		Output:   "Workspace location, team network prefix and next steps.",
		Flags: map[string]string{
			"--dir":      orgDirectory,
			"--account":  "Twelve-digit AWS account ID.",
			"--operator": "Lowercase operator email. Its domain determines the organization.",
			"--primary":  "Reserved single-seat /24 in 10.0.0.0/8.",
			"--team":     "Separate shared /24 in 10.0.0.0/8.",
			"--profile":  "Use a reviewed profile JSON instead of the four site flags.",
		},
		Examples: []string{"org init --account 123456789012 --operator ops@example.org --primary 10.90.40.0/24 --team 10.90.41.0/24", "org init --profile profile.json --dir private-build"},
		Notes:    "Checks the installed module checksum before rendering. Creates no AWS resources. Never place the workspace inside a repository.",
	},
	{
		Path: "org build", Syntax: "org build [--dir DIR]",
		Summary:  "Test the reviewed workspace and package one Linux executable for all three hosts.",
		Requires: "Trusted org init workspace without state, Bash, Go and a C compiler for race tests.",
		Output:   "SHA-256 digests for the Linux executable, controller and guard archives under state/.",
		Effects:  []string{"executes-workspace-tests", "local-write", "may-download-module"},
		Flags:    map[string]string{"--dir": orgDirectory},
		Examples: []string{"org build"},
	},
	{
		Path: "org plan", Syntax: "org plan [--zone ZONE] [--dir DIR]",
		Summary:  "Preview the shared AWS network foundation offline.",
		Requires: "An operator workspace. No AWS credentials required.",
		Output:   "JSON with the team CIDR, billable resources, template hash and approval digest.",
		Effects:  []string{"read"},
		Flags:    map[string]string{"--dir": orgDirectory, "--zone": "Availability zone. Default us-east-2a."},
		Examples: []string{"org plan"},
	},
	{
		Path: "org deploy", Syntax: "org deploy --approve SHA256 [--zone ZONE] [--dir DIR]",
		Summary:  "Create only the reviewed AWS network foundation. AWS charges apply.",
		Requires: "An operator workspace, AWS credentials and matching plan digest.",
		Output:   "CloudFormation stack ID and polling instructions. Creation is asynchronous.",
		Effects:  []string{"creates-billable-aws-resources"},
		Flags:    map[string]string{"--dir": orgDirectory, "--zone": "Use the same zone as the plan.", "--approve": "Reviewed approval_sha256 from miso org plan."},
		Examples: []string{"org deploy --approve SHA256"},
		Notes:    "Create only. Existing stacks cannot be updated or replaced. Image, controller and worker deployment remain separate.",
	},
	{
		Path: "org status", Syntax: "org status [--dir DIR]",
		Summary:  "Read the eight named Miso CloudFormation stack states.",
		Requires: "An operator workspace and AWS credentials with DescribeStacks access.",
		Output:   "JSON map of stack names to states. This does not check application health.",
		Effects:  []string{"aws-read"},
		Flags:    map[string]string{"--dir": orgDirectory},
		Examples: []string{"org status"},
	},
	{
		Path: "org spend", Syntax: "org spend [--dir DIR | --profile FILE] [[--month YYYY-MM] [--assignment SLOT:GENERATION ...] | --days N --controller ID --guard ID --seat SPEC ...]",
		Summary:  "Read tagged AWS charges for a UTC month or estimate recent running costs.",
		Requires: "AWS operator credentials. Billing uses ce:GetCostAndUsage and cost allocation tags. Usage reads EC2 inventory and CloudWatch statistics.",
		Effects:  []string{"aws-read", "billable-api-requests"},
		Output:   "JSON with unblended USD and allocation details, or observed minutes, gaps and partial USD estimates.",
		Flags: map[string]string{
			"--dir":        orgDirectory,
			"--profile":    "Read an organization profile JSON directly instead of an initialized workspace. Select credentials via AWS_PROFILE.",
			"--month":      "Current UTC month by default. Past months are also accepted.",
			"--days":       "Estimate the last 1–7 days of usage. Requires controller, guard and at least one seat.",
			"--controller": "Controller EC2 instance ID.",
			"--guard":      "Egress guard EC2 instance ID in the same VPC.",
			"--seat":       "Repeat SLOT:INSTANCE_ID:SIZE[:MIB_PER_SEC[:GIB]]. Size is standard, memory or large. Throughput is 125, 250 or 500. Storage defaults to 500 GiB. Use 300 for two disks.",
			"--assignment": "Repeat for each exact slot and generation to attribute seat costs. Unmapped stacks stay unallocated.",
		},
		Examples: []string{"org spend", "org spend --profile profile.json --month 2026-01 --assignment dev01:g1 --assignment dev02:g1", "org spend --days 1 --controller i-11111111111111111 --guard i-22222222222222222 --seat dev01:i-33333333333333333:standard"},
		Notes:    "Cost Explorer charges per request and can revise provisional data. This report overlaps OpenTelemetry usage estimates. Never add the two.",
	},
	{
		Path: "org fingerprint", Syntax: "org fingerprint [--dir DIR]",
		Summary:  "Print the public controller fingerprint for developers to verify.",
		Requires: "Operator workspace with state/config/controller-pins.json.",
		Effects:  []string{"read"}, Output: "SHA-256 of the front certificate in lowercase hex.",
		Flags:    map[string]string{"--dir": orgDirectory},
		Examples: []string{"org fingerprint"},
	},
	{
		Path: "org enrollment", Syntax: "org enrollment --address IP [--dir DIR]",
		Summary:  "Print the public enrollment document for managed installations.",
		Requires: "Operator workspace with public pins and an independently verified Tailscale IPv4 address.",
		Effects:  []string{"read"}, Output: "JSON with address and server_ca_pem. Does not enroll a device.",
		Flags:    map[string]string{"--dir": orgDirectory, "--address": "Controller Tailscale IPv4 address without a port."},
		Examples: []string{"org enrollment --address 100.64.0.1"},
	},
	{
		Path: "controller serve", Syntax: "controller serve",
		Summary:  "Run the private Tailscale controller on its Linux host.",
		Requires: "Installed controller configuration, persistent state and the controller AWS role.",
		Effects:  []string{"service", "tailnet-listener", "may-start-billing"}, Output: "Service logs. Normally started by systemd.",
		Examples: []string{"controller serve"},
	},
	{
		Path: "guest serve", Syntax: "guest serve",
		Summary:  "Run the workstation activity and hibernation service on Linux.",
		Requires: "An enrolled Linux workstation with its own EC2 instance profile.",
		Effects:  []string{"service", "may-hibernate"}, Output: "Service logs. Normally started by systemd.",
		Examples: []string{"guest serve"},
	},
	{
		Path: "guest run", Syntax: "guest run -- PROGRAM [ARG ...]",
		Summary:  "Start a supervised job inside a workstation, surviving SSH disconnects.",
		Requires: "Run inside a provisioned Linux workstation as dev.",
		Effects:  []string{"execute", "local-write"}, Output: "Job identifier and log path.",
		Examples: []string{"guest run -- go test ./..."},
	},
	{
		Path: "guard serve", Syntax: "guard serve --listen IP:3128 --allow FILE",
		Summary:  "Run the HTTPS egress guard on its private Linux host.",
		Requires: "Private IPv4 address and reviewed destination allowlist.",
		Effects:  []string{"service", "network-listener"}, Output: "Service logs. Normally started by systemd.",
		Flags:    map[string]string{"--listen": "Private guard IPv4 address on port 3128.", "--allow": "Destination policy file."},
		Examples: []string{"guard serve --listen 10.90.41.52:3128 --allow /opt/miso-guard/services.txt"},
	},
	{
		Path:     "ssh-proxy",
		Syntax:   "ssh-proxy ALIAS",
		Summary:  "Internal transport for the generated OpenSSH profile.",
		Requires: assigned,
		Effects:  []string{"internal", "binary-stream", "may-start-billing"},
		Output:   "Raw SSH stream. Never parse this as text.",
		Examples: []string{"ssh -- pwd"},
		Notes:    "Invoked automatically by OpenSSH with the pinned alias. Agents should use miso ssh instead.",
	},
}

func helpTopic(args []string) (path string, machine, ok bool) {
	if len(args) == 0 {
		return "", false, true
	}
	// Never interpret a remote command's help, arguments or flags locally.
	if args[0] == "ssh" && len(args) > 1 && args[1] == "--" || len(args) > 2 && args[0] == "guest" && args[1] == "run" && args[2] == "--" {
		return "", false, false
	}
	if args[len(args)-1] == "--json" {
		machine = true
		args = args[:len(args)-1]
	}
	if len(args) == 0 {
		return "", false, false
	}
	switch {
	case args[0] == "help" || args[0] == "--help" || args[0] == "-h":
		args = args[1:]
		if len(args) > 0 && args[0] == "--json" {
			machine = true
			args = args[1:]
		}
	case args[len(args)-1] == "--help" || args[len(args)-1] == "-h":
		args = args[:len(args)-1]
	case !machine && len(args) == 1 && (args[0] == "config" || args[0] == "machine" || args[0] == "org" || args[0] == "controller" || args[0] == "guest" || args[0] == "guard"):
	default:
		return "", false, false
	}
	if len(args) == 1 && (args[0] == "help" || args[0] == "--help" || args[0] == "-h") {
		args = nil
	}
	path = strings.Join(args, " ")
	if path == "config set idle-timeout" || path == "config set hibernation.idle_timeout" || path == "config set ssh.auto_wake" {
		path = "config set"
	}
	return path, machine, true
}

func usageError(args []string) error {
	if len(args) > 0 {
		for _, n := range []int{2, 1} {
			if len(args) < n {
				continue
			}
			path := strings.Join(args[:n], " ")
			for _, cmd := range commands {
				if cmd.Path == path || strings.HasPrefix(cmd.Path, path+" ") {
					return fmt.Errorf("invalid arguments. Run miso %s --help", path)
				}
			}
		}
	}
	return errors.New("unknown command. Run miso help")
}

func printHelp(w io.Writer, path string, machine bool) error {
	var list []commandHelp
	for _, cmd := range commands {
		if path == "" || cmd.Path == path || strings.HasPrefix(cmd.Path, path+" ") {
			list = append(list, cmd)
		}
	}
	if len(list) == 0 {
		if machine {
			if err := json.NewEncoder(w).Encode(map[string]any{"schema_version": 1, "error": "unknown help topic", "hint": "miso help --json"}); err != nil {
				return err
			}
		}
		return errors.New("unknown help topic. Run miso help for available commands")
	}
	if machine {
		return json.NewEncoder(w).Encode(struct {
			Schema   int           `json:"schema_version"`
			Name     string        `json:"name"`
			Commands []commandHelp `json:"commands"`
		}{1, edition, list})
	}
	if len(list) == 1 {
		c := list[0]
		fmt.Fprintf(w, "Usage: miso %s\n\n%s\n\nRequires  %s\nOutput    %s\n", c.Syntax, c.Summary, c.Requires, c.Output)
		if c.Notes != "" {
			fmt.Fprintln(w, "\n"+c.Notes)
		}
		if len(c.Flags) > 0 {
			fmt.Fprintln(w, "\nOptions")
			for _, k := range slices.Sorted(maps.Keys(c.Flags)) {
				fmt.Fprintf(w, "  %-23s %s\n", k, c.Flags[k])
			}
		}
		fmt.Fprintln(w, "\nExamples")
		for _, example := range c.Examples {
			fmt.Fprintln(w, "  miso "+example)
		}
	} else {
		fmt.Fprintf(w, "%s — your personal cloud workstation\n\nUsage: miso [command] [options]\n\n", edition)
		for _, c := range list {
			if c.Path != "ssh-proxy" {
				fmt.Fprintf(w, "  %-20s %s\n", c.Path, c.Summary)
			}
		}
		if path == "" {
			fmt.Fprintln(w, "\nFirst use    miso machine create  (provisioning can start billing)\nConnect      miso ssh  (wakes by default)\nAgent flow   miso status  (read-only)\nIf asleep    miso open --wait  (syncs preferences and starts billing, confirm first)\nWhen ready   miso ssh -- pwd\nInspect      miso help --json")
		}
	}
	fmt.Fprintln(w, "\nUse miso help <command> or miso <command> --help (-h). Append --json for structured help.")
	return nil
}
