package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/probelabs/miso/internal/org"
)

// Operator commands never use the developer's enrollment, Keychain or tailnet.
func parseOrg(args []string) (operation, error) {
	if len(args) < 2 {
		return operation{}, usageError(args)
	}
	switch args[1] {
	case "init", "fingerprint", "enrollment", "build", "plan", "deploy", "status", "spend":
	default:
		return operation{}, usageError(args)
	}
	seen := map[string]bool{}
	for i := 2; i < len(args); i += 2 {
		key := args[i]
		if (seen[key] && key != "--assignment" && key != "--seat") || i+1 >= len(args) || args[i+1] == "" || strings.HasPrefix(args[i+1], "--") {
			return operation{}, usageError(args)
		}
		switch key {
		case "--dir":
		case "--month", "--assignment", "--days", "--guard", "--controller", "--seat":
			if args[1] != "spend" {
				return operation{}, usageError(args)
			}
		case "--zone":
			if args[1] != "plan" && args[1] != "deploy" {
				return operation{}, usageError(args)
			}
		case "--approve":
			if args[1] != "deploy" {
				return operation{}, usageError(args)
			}
		case "--address":
			if args[1] != "enrollment" {
				return operation{}, usageError(args)
			}
		case "--profile":
			if args[1] != "init" && args[1] != "spend" {
				return operation{}, usageError(args)
			}
		case "--account", "--operator", "--primary", "--team":
			if args[1] != "init" {
				return operation{}, usageError(args)
			}
		default:
			return operation{}, usageError(args)
		}
		seen[key] = true
	}
	if args[1] == "spend" {
		usage := seen["--days"] || seen["--guard"] || seen["--controller"] || seen["--seat"]
		complete := seen["--days"] && seen["--guard"] && seen["--controller"] && seen["--seat"]
		billing := seen["--month"] || seen["--assignment"]
		if (seen["--dir"] && seen["--profile"]) || (usage && (!complete || billing)) {
			return operation{}, usageError(args)
		}
	}
	if args[1] == "init" {
		if seen["--profile"] {
			if seen["--account"] || seen["--operator"] || seen["--primary"] || seen["--team"] {
				return operation{}, usageError(args)
			}
		} else if !seen["--account"] || !seen["--operator"] || !seen["--primary"] || !seen["--team"] {
			return operation{}, usageError(args)
		}
	}
	if args[1] == "enrollment" && !seen["--address"] || args[1] == "deploy" && !seen["--approve"] {
		return operation{}, usageError(args)
	}
	return operation{action: "org", mode: args[1], args: args[2:]}, nil
}

func runOrg(ctx context.Context, op operation, w io.Writer) error {
	flags := map[string]string{}
	var spend org.SpendOptions
	for i := 0; i < len(op.args); i += 2 {
		switch op.args[i] {
		case "--assignment":
			spend.Assignments = append(spend.Assignments, op.args[i+1])
		case "--seat":
			spend.Seats = append(spend.Seats, op.args[i+1])
		default:
			flags[op.args[i]] = op.args[i+1]
		}
	}
	root := flags["--dir"]
	if root == "" && (op.mode != "spend" || flags["--profile"] == "") {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		root = filepath.Join(home, "miso-operator")
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	if op.mode == "init" {
		var p org.Profile
		if path := flags["--profile"]; path != "" {
			p, err = readProfile(path)
			if err != nil {
				return err
			}
		} else {
			_, domain, _ := strings.Cut(flags["--operator"], "@")
			p = org.Profile{Account: flags["--account"], Domain: domain, Operator: flags["--operator"], Primary: flags["--primary"], Team: flags["--team"]}
		}
		if err := org.Init(ctx, root, p); err != nil {
			return err
		}
		_, err := fmt.Fprintf(w, "Prepared %s for %s (%s). No AWS resources created.\nTeam NetworkPrefix: %s\nReview profile.json and module.txt, then follow build/docs/aws-setup.md.\n", root, p.Domain, p.Account, strings.TrimSuffix(p.Team, ".0/24"))
		return err
	}
	if op.mode == "build" || op.mode == "plan" || op.mode == "deploy" || op.mode == "status" || op.mode == "spend" {
		path := flags["--profile"]
		if path == "" {
			path = filepath.Join(root, "profile.json")
		}
		p, err := readProfile(path)
		if err != nil {
			return err
		}
		if flags["--profile"] == "" {
			if err := org.CheckWorkspace(root, p); err != nil {
				return err
			}
		}
		var result any
		switch op.mode {
		case "build":
			result, err = org.Build(ctx, root, p)
		case "spend":
			spend.Month, spend.Controller, spend.Guard = flags["--month"], flags["--controller"], flags["--guard"]
			if raw := flags["--days"]; raw != "" {
				spend.Days, err = strconv.Atoi(raw)
				if err != nil || spend.Days < 1 || spend.Days > 7 {
					return errors.New("expected --days from 1 to 7")
				}
			}
			result, err = org.Spend(ctx, p, spend)
		default:
			result, err = org.Foundation(ctx, p, op.mode, flags["--zone"], flags["--approve"])
		}
		if err != nil {
			return err
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(result)
	}
	raw, err := os.ReadFile(filepath.Join(root, "state", "config", "controller-pins.json"))
	if err != nil {
		return fmt.Errorf("expected the public pins from the controller plan: %w", err)
	}
	var front, relay string
	if err := decodeFields(raw, map[string]any{"front": &front, "relay": &relay}); err != nil || relay == "" {
		return errors.New("invalid controller pin bundle")
	}
	if err := verifyControllerPin(front); err != nil {
		return err
	}
	if op.mode == "fingerprint" {
		_, err = fmt.Fprintln(w, controllerFingerprint(front))
		return err
	}
	addr, err := controllerAddress(flags["--address"] + ":443")
	if err != nil {
		return err
	}
	return json.NewEncoder(w).Encode(map[string]string{"address": addr.String(), "server_ca_pem": front})
}

func readProfile(path string) (org.Profile, error) {
	var p org.Profile
	raw, err := os.ReadFile(path)
	if err != nil {
		return p, err
	}
	if err := decodeFields(raw, map[string]any{
		"account": &p.Account, "domain": &p.Domain, "pilot_login": &p.Operator, "primary": &p.Primary, "team": &p.Team,
		"account_label": &p.AccountLabel, "namespace": &p.Namespace, "primary_host": &p.PrimaryHost, "pilot_host": &p.PilotHost,
		"original_instance": &p.OriginalInstance, "isolated_instance": &p.IsolatedInstance, "bronto_eu": &p.BrontoEU,
		"precreate_profiles": &p.PrecreateProfiles,
	}); err != nil {
		return p, errors.New("expected an organization profile with account, domain, pilot_login, primary and team")
	}
	return p, nil
}
