package org

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	cf "github.com/aws/aws-sdk-go-v2/service/cloudformation"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	templates "github.com/probelabs/miso/infra/aws"
)

const foundation = "miso-workstations-foundation-miso"

func TestOfflineReview(t *testing.T) {
	t.Setenv("AWS_PROFILE", "no-such-profile")
	if _, err := Foundation(t.Context(), sample, "plan", "", ""); err != nil {
		t.Fatal(err)
	}
	_, token, err := plan(sample, "")
	if err != nil || len(token) != 64 {
		t.Fatal(token, err)
	}
	for _, change := range []string{"account", "zone", "team"} {
		p, zone := sample, ""
		switch change {
		case "account":
			p.Account = "777777777777"
		case "zone":
			zone = "us-east-2b"
		case "team":
			p.Team = "10.8.9.0/24"
		}
		if _, err := Foundation(t.Context(), p, "deploy", zone, token); err == nil || !strings.Contains(err.Error(), "approval") {
			t.Fatal(change, err)
		}
	}
	if _, _, err := plan(sample, "us-west-1a"); err == nil {
		t.Fatal("wrong region")
	}
}

func TestCloudFormationWire(t *testing.T) {
	f, sum, err := plan(sample, "")
	if err != nil {
		t.Fatal(err)
	}
	var writes, reads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		switch op := r.PostFormValue("Action"); op {
		case "GetCallerIdentity":
			fmt.Fprintf(w, "<GetCallerIdentityResponse><GetCallerIdentityResult><Account>%s</Account></GetCallerIdentityResult></GetCallerIdentityResponse>", sample.Account)
		case "CreateStack":
			writes.Add(1)
			for k, want := range map[string]string{"StackName": foundation, "Parameters.member.1.ParameterKey": "Zone", "Parameters.member.1.ParameterValue": f.Zone, "Parameters.member.2.ParameterKey": "NetworkPrefix", "Parameters.member.2.ParameterValue": strings.TrimSuffix(sample.Team, ".0/24"), "EnableTerminationProtection": "true", "TemplateBody": templates.Foundation, "ClientRequestToken": "miso-" + sum} {
				if r.PostFormValue(k) != want {
					t.Error("unexpected input", k)
				}
			}
			fmt.Fprint(w, "<CreateStackResponse><CreateStackResult><StackId>stack123</StackId></CreateStackResult></CreateStackResponse>")
		case "DescribeStacks":
			reads.Add(1)
			name := r.PostFormValue("StackName")
			if !strings.HasPrefix(name, "miso-workstations-") {
				t.Error("unscoped read")
			}
			if name == foundation {
				fmt.Fprintf(w, "<DescribeStacksResponse><DescribeStacksResult><Stacks><member><StackName>%s</StackName><StackStatus>CREATE_COMPLETE</StackStatus></member></Stacks></DescribeStacksResult></DescribeStacksResponse>", name)
			} else {
				w.WriteHeader(400)
				fmt.Fprint(w, "<ErrorResponse><Error><Code>ValidationError</Code><Message>Stack does not exist</Message></Error></ErrorResponse>")
			}
		default:
			t.Errorf("unexpected AWS action %q", op)
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	cfg := aws.Config{Region: f.Region, Credentials: aws.AnonymousCredentials{}, BaseEndpoint: aws.String(server.URL), HTTPClient: server.Client()}
	caller, stacks := sts.NewFromConfig(cfg), cf.NewFromConfig(cfg)
	other := f
	other.Account = "888888888888"
	if _, err := execute(t.Context(), caller, stacks, other, "deploy", sum); err == nil || writes.Load() != 0 {
		t.Fatal("account mismatch")
	}
	out, err := execute(t.Context(), caller, stacks, f, "deploy", sum)
	if err != nil || writes.Load() != 1 || out.(map[string]string)["requested_stack"] != "stack123" {
		t.Fatal(err, out)
	}
	out, err = execute(t.Context(), caller, stacks, f, "status", "")
	if err != nil || writes.Load() != 1 || reads.Load() != 8 || out.(map[string]string)[foundation] != "CREATE_COMPLETE" || out.(map[string]string)["miso-workstations-builder"] != "ABSENT" {
		t.Fatal(err, out)
	}
}
