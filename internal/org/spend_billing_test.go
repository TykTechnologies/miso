package org

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/costexplorer"
	"github.com/aws/aws-sdk-go-v2/service/costexplorer/types"
)

type fakeBilling struct {
	calls []*costexplorer.GetCostAndUsageInput
	pages []*costexplorer.GetCostAndUsageOutput
}

func (f *fakeBilling) GetCostAndUsage(_ context.Context, query *costexplorer.GetCostAndUsageInput, _ ...func(*costexplorer.Options)) (*costexplorer.GetCostAndUsageOutput, error) {
	f.calls = append(f.calls, query)
	if len(f.pages) == 0 {
		return nil, errors.New("unexpected Cost Explorer call")
	}
	result := f.pages[0]
	f.pages = f.pages[1:]
	return result, nil
}

var (
	billingNow   = time.Date(2026, 12, 23, 23, 59, 59, 0, time.UTC)
	billingScope = spendScope{Account: "123456789012", Project: "example-workstations"}
)

func testCost(raw string) map[string]types.MetricValue {
	return map[string]types.MetricValue{"UnblendedCost": {Amount: aws.String(raw), Unit: aws.String("USD")}}
}

func testGroup(stack, raw string) types.Group {
	return types.Group{Keys: []string{"aws:cloudformation:stack-name$" + stack}, Metrics: testCost(raw)}
}

func testBillingPage(token string, groups ...types.Group) *costexplorer.GetCostAndUsageOutput {
	return &costexplorer.GetCostAndUsageOutput{
		ResultsByTime: []types.ResultByTime{{
			TimePeriod: &types.DateInterval{Start: aws.String("2026-12-01"), End: aws.String("2026-12-24")},
			Groups:     groups,
		}},
		NextPageToken: aws.String(token),
	}
}

func testControl(raw string) *costexplorer.GetCostAndUsageOutput {
	page := testBillingPage("")
	page.ResultsByTime[0].Total = testCost(raw)
	return page
}

func TestBillingWindowAndValidation(t *testing.T) {
	for _, tc := range []struct{ month, end string }{
		{"2026-12", "2026-12-24"}, {"2024-02", "2024-03-01"}, {"2025-12", "2026-01-01"},
	} {
		local := billingNow.In(time.FixedZone("UTC+1", 3600))
		period, _, err := billingInputs(local, tc.month, nil)
		if err != nil || *period.Start != tc.month+"-01" || *period.End != tc.end {
			t.Errorf("month %s: %v (%v)", tc.month, period, err)
		}
	}
	for _, month := range []string{"2027-01", "2025-13", "2026-2", "", "0000-01"} {
		if err := validateBilling(billingNow, month, nil); err == nil {
			t.Errorf("accepted month %q", month)
		}
	}
	for _, assignments := range [][]string{{"a-b:c", "a:b-c"}, {"p:g", "p:g"}, {"a"}, {"*:g"}, {"a:g:a"}, {"team:worker"}, {"controller:team"}, {"perimeter:miso"}, {"team-worker:v2"}} {
		client := new(fakeBilling)
		if _, err := billingSpend(t.Context(), client, billingScope, billingNow, "2026-12", assignments); err == nil || len(client.calls) != 0 {
			t.Errorf("invalid mapping %v reached AWS or was accepted", assignments)
		}
	}
}

func TestBillingTaggedScopeAndCredits(t *testing.T) {
	control := testControl("1.25")
	page := testBillingPage("next",
		testGroup("example-workstations-a-b-g1", "0.333"),
		testGroup("example-workstations-controller", "0.1"),
		testGroup("example-workstations-team-worker-v2", "0.1"),
		testGroup("example-workstations-trial", "0.6"))
	page.ResultsByTime[0].Estimated = true
	client := &fakeBilling{pages: []*costexplorer.GetCostAndUsageOutput{
		control, page, testBillingPage("",
			testGroup("example-workstations-a-b-g2", "-0.033"),
			testGroup("", "0.1"),
			testGroup("other-workstations-b-g1", "0.02"),
			testGroup("example-workstations-a-b-g3", "0.03")),
	}}
	got, err := billingSpend(t.Context(), client, billingScope, billingNow, "2026-12", []string{"a-b:g1", "z:g1", "a-b:g2", "b:g1"})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"basis":                    "AWS Cost Explorer, Project=example-workstations, unblended USD. Do not add to usage estimates.",
		"aws_estimated":            true,
		"tagged_usd":               "1.25",
		"from_utc":                 "2026-12-01",
		"until_utc_exclusive":      "2026-12-24",
		"assignments_without_rows": []string{"b:g1", "z:g1"},
		"unallocated_detail_usd":   map[string]string{"no_stack_tag": "0.1", "unknown_stack": "0.05"},
		"by_category_usd":          map[string]string{"seat/a-b": "0.300", "shared": "0.2", "validation": "0.6", "unallocated": "0.15"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
	if len(client.calls) != 3 {
		t.Fatalf("got %d queries", len(client.calls))
	}
	filter := &types.Expression{And: []types.Expression{
		{Dimensions: &types.DimensionValues{Key: "LINKED_ACCOUNT", Values: []string{billingScope.Account}}},
		{Tags: &types.TagValues{Key: aws.String("Project"), Values: []string{billingScope.Project}}},
	}}
	var grouping []types.GroupDefinition
	for i, request := range client.calls {
		if request.Granularity != "MONTHLY" || !reflect.DeepEqual(request.Metrics, []string{"UnblendedCost"}) || !reflect.DeepEqual(request.Filter, filter) {
			t.Fatalf("incorrect query scope on call %d: %#v", i, request)
		}
		if i == 1 {
			grouping = []types.GroupDefinition{{Type: "TAG", Key: aws.String("aws:cloudformation:stack-name")}}
		}
		if !reflect.DeepEqual(request.GroupBy, grouping) {
			t.Errorf("incorrect grouping on call %d", i)
		}
		if aws.ToString(request.NextPageToken) != []string{"", "", "next"}[i] {
			t.Errorf("wrong token on call %d", i)
		}
	}
}

func TestBillingPrecision(t *testing.T) {
	control := testControl("234567890123456789.12345678900")
	control.ResultsByTime[0].Estimated = true
	client := &fakeBilling{pages: []*costexplorer.GetCostAndUsageOutput{
		control, testBillingPage("", testGroup("example-workstations-foundation-miso", "234567890123456789.12345678899"), testGroup("example-workstations-team-network", "1e-11")),
	}}
	raw, err := billingSpend(t.Context(), client, billingScope, billingNow, "2026-12", nil)
	if err != nil {
		t.Fatal(err)
	}
	result := raw.(map[string]any)
	if result["aws_estimated"] != true || result["tagged_usd"] != "234567890123456789.12345678900" || result["by_category_usd"].(map[string]string)["shared"] != result["tagged_usd"] {
		t.Fatalf("unexpected result %v", raw)
	}
}

func TestBillingRejectsInconsistentResponses(t *testing.T) {
	control := testControl("1.25")
	truncated := testControl("1.25")
	truncated.NextPageToken = aws.String("remaining")
	wrongPeriod := testBillingPage("", testGroup("", "1.25"))
	wrongPeriod.ResultsByTime[0].TimePeriod.End = aws.String("2026-12-25")
	badCurrency := testGroup("", "1.25")
	badCurrency.Metrics["UnblendedCost"] = types.MetricValue{Amount: aws.String("1.25"), Unit: aws.String("EUR")}
	for name, pages := range map[string][]*costexplorer.GetCostAndUsageOutput{
		"no data":           {control, testBillingPage("")},
		"truncated control": {truncated},
		"missing page":      {control, testBillingPage("more", testGroup("", "1.25"))},
		"wrong period":      {control, wrongPeriod},
		"wrong currency":    {control, testBillingPage("", badCurrency)},
		"nonfinite":         {control, testBillingPage("", testGroup("", "NaN"))},
		"invalid decimal":   {control, testBillingPage("", testGroup("", "5/4"))},
		"too much rounding": {control, testBillingPage("", testGroup("", "1.25000100000000000001"))},
		"repeated token":    {control, testBillingPage("x"), testBillingPage("x")},
		"duplicate stack":   {control, testBillingPage("x", testGroup("", "0.25")), testBillingPage("", testGroup("", "1"))},
		"wrong key":         {control, testBillingPage("", types.Group{Keys: []string{"Project$group"}, Metrics: testCost("1.25")})},
		"missing total":     {testBillingPage("")},
		"empty response":    {{}},
	} {
		t.Run(name, func(t *testing.T) {
			client := &fakeBilling{pages: pages}
			got, err := billingSpend(t.Context(), client, billingScope, billingNow, "2026-12", nil)
			if err == nil || got != nil {
				t.Fatalf("unexpected report %v, err %v", got, err)
			}
		})
	}
}
