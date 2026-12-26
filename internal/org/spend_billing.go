package org

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/costexplorer"
	"github.com/aws/aws-sdk-go-v2/service/costexplorer/types"
)

const (
	stackTag   = "aws:cloudformation:stack-name"
	costMetric = "UnblendedCost"
)

type billingClient interface {
	GetCostAndUsage(context.Context, *costexplorer.GetCostAndUsageInput, ...func(*costexplorer.Options)) (*costexplorer.GetCostAndUsageOutput, error)
}

var billingAssignment = regexp.MustCompile("^[a-z0-9][a-z0-9-]{0,23}:[a-z0-9][a-z0-9-]{0,23}$")

func validateBilling(now time.Time, month string, assignments []string) error {
	_, _, err := billingInputs(now, month, assignments)
	return err
}

func billingInputs(now time.Time, month string, assignments []string) (*types.DateInterval, map[string]string, error) {
	start, err := time.Parse("2006-01", month)
	if err != nil || start.Year() == 0 || start.After(now) {
		return nil, nil, errors.New("expected a current or past UTC month in YYYY-MM format")
	}
	end := start.AddDate(0, 1, 0)
	if tomorrow := now.UTC().Truncate(24*time.Hour).AddDate(0, 0, 1); tomorrow.Before(end) {
		end = tomorrow
	}

	// Reserve known stack names before accepting operator assignments. Both
	// slot and generation can contain '-', so inferring one by splitting a
	// stack name could attribute charges to the wrong person.
	stacks := make(map[string]string)
	for _, name := range []string{
		"controller", "foundation", "perimeter", "controller-miso", foundationSuffix, "perimeter-miso",
		"controller-team", "team-network", "team-roles", "team-worker", "team-worker-v2",
	} {
		stacks[name] = "shared"
	}
	for _, name := range []string{"benchmark", "builder", "candidate", "release", "speed", "trial"} {
		stacks[name] = "validation"
	}
	for _, spec := range assignments {
		if !billingAssignment.MatchString(spec) {
			return nil, nil, errors.New("expected assignment slot:generation with 1-24 lowercase letters, digits or hyphens per label")
		}
		name := strings.Replace(spec, ":", "-", 1)
		if _, ok := stacks[name]; ok {
			return nil, nil, fmt.Errorf("duplicate or ambiguous stack mapping for %q", spec)
		}
		slot, _, _ := strings.Cut(spec, ":")
		stacks[name] = "seat/" + slot
	}
	return &types.DateInterval{Start: aws.String(start.Format(time.DateOnly)), End: aws.String(end.Format(time.DateOnly))}, stacks, nil
}

// Cost Explorer returns decimal strings, including credits. Keep both the
// exact value and the number of fractional places through aggregation.
type billingAmount struct {
	value big.Rat
	scale int
}

var billingDecimal = regexp.MustCompile("^[+-]?[0-9]+(?:[.]([0-9]+))?(?:[Ee]([+-]?[0-9]{1,3}))?$")

func readUSD(metrics map[string]types.MetricValue) (*billingAmount, error) {
	m := metrics[costMetric]
	raw := aws.ToString(m.Amount)
	n := new(billingAmount)
	parts := billingDecimal.FindStringSubmatch(raw)
	if aws.ToString(m.Unit) != "USD" || parts == nil {
		return nil, errors.New("expected a decimal AWS unblended cost in USD")
	}
	if _, ok := n.value.SetString(raw); !ok {
		return nil, errors.New("invalid AWS unblended cost")
	}
	exponent, _ := strconv.Atoi(parts[2])
	n.scale = max(0, len(parts[1])-exponent)
	return n, nil
}

type billingTotals map[string]*billingAmount

func (totals billingTotals) add(key string, amount *billingAmount) {
	if totals[key] == nil {
		totals[key] = new(billingAmount)
	}
	n := totals[key]
	n.value.Add(&n.value, &amount.value)
	n.scale = max(n.scale, amount.scale)
}

func (totals billingTotals) amounts() map[string]string {
	out := make(map[string]string, len(totals))
	for k, n := range totals {
		out[k] = n.value.FloatString(n.scale)
	}
	return out
}

func billingPage(ctx context.Context, ce billingClient, query costexplorer.GetCostAndUsageInput) (types.ResultByTime, string, error) {
	result, err := ce.GetCostAndUsage(ctx, &query)
	if err != nil {
		return types.ResultByTime{}, "", fmt.Errorf("read AWS Cost Explorer: %w", err)
	}
	if result == nil || len(result.ResultsByTime) != 1 {
		return types.ResultByTime{}, "", errors.New("expected one monthly Cost Explorer result")
	}
	row := result.ResultsByTime[0]
	if row.TimePeriod == nil || aws.ToString(row.TimePeriod.Start) != *query.TimePeriod.Start || aws.ToString(row.TimePeriod.End) != *query.TimePeriod.End {
		return types.ResultByTime{}, "", errors.New("unexpected Cost Explorer period")
	}
	return row, aws.ToString(result.NextPageToken), nil
}

func billingSpend(ctx context.Context, ce billingClient, scope spendScope, now time.Time, month string, assignments []string) (any, error) {
	period, categories, err := billingInputs(now, month, assignments)
	if err != nil {
		return nil, err
	}
	query := costexplorer.GetCostAndUsageInput{
		TimePeriod:  period,
		Granularity: types.GranularityMonthly,
		Metrics:     []string{costMetric},
		Filter: &types.Expression{And: []types.Expression{
			{Dimensions: &types.DimensionValues{Key: types.DimensionLinkedAccount, Values: []string{scope.Account}}},
			{Tags: &types.TagValues{Key: aws.String("Project"), Values: []string{scope.Project}}},
		}},
	}
	control, next, err := billingPage(ctx, ce, query)
	if err != nil {
		return nil, err
	}
	if next != "" {
		return nil, errors.New("incomplete monthly control total")
	}
	total, err := readUSD(control.Total)
	if err != nil {
		return nil, err
	}
	estimated := control.Estimated
	query.GroupBy = []types.GroupDefinition{{Type: types.GroupDefinitionTypeTag, Key: aws.String(stackTag)}}
	amounts, unallocated := billingTotals{}, billingTotals{}
	seen, tokens := make(map[string]bool), make(map[string]bool)
	for {
		row, token, err := billingPage(ctx, ce, query)
		if err != nil {
			return nil, err
		}
		estimated = estimated || row.Estimated
		for _, group := range row.Groups {
			if len(group.Keys) != 1 {
				return nil, errors.New("expected a single stack tag per cost group")
			}
			stack, ok := strings.CutPrefix(group.Keys[0], stackTag+"$")
			if !ok || seen[stack] {
				return nil, errors.New("unexpected or duplicate cost group")
			}
			seen[stack] = true
			amount, err := readUSD(group.Metrics)
			if err != nil {
				return nil, err
			}
			category := ""
			if suffix, ok := strings.CutPrefix(stack, scope.Project+"-"); ok {
				category = categories[suffix]
			}
			if category == "" {
				category = "unallocated"
				reason := "unknown_stack"
				if stack == "" {
					reason = "no_stack_tag"
				}
				unallocated.add(reason, amount)
			}
			amounts.add(category, amount)
		}
		if token == "" {
			break
		}
		if tokens[token] {
			return nil, errors.New("repeated Cost Explorer page token")
		}
		tokens[token] = true
		query.NextPageToken = aws.String(token)
	}
	if len(seen) == 0 {
		return nil, errors.New("no tagged billing data available")
	}
	// AWS rounds each group independently. Allow at most a microdollar.
	var diff big.Rat
	for _, n := range amounts {
		diff.Add(&diff, &n.value)
	}
	diff.Sub(&diff, &total.value)
	if diff.Abs(&diff).Cmp(big.NewRat(1, 1_000_000)) > 0 {
		return nil, errors.New("grouped charges do not match the tagged total")
	}
	missing := []string{}
	for _, spec := range assignments {
		if !seen[scope.Project+"-"+strings.Replace(spec, ":", "-", 1)] {
			missing = append(missing, spec)
		}
	}
	sort.Strings(missing)
	return map[string]any{
		"basis":                    fmt.Sprintf("AWS Cost Explorer, Project=%s, unblended USD. Do not add to usage estimates.", scope.Project),
		"from_utc":                 *period.Start,
		"until_utc_exclusive":      *period.End,
		"aws_estimated":            estimated,
		"tagged_usd":               total.value.FloatString(total.scale),
		"assignments_without_rows": missing,
		"unallocated_detail_usd":   unallocated.amounts(),
		"by_category_usd":          amounts.amounts(),
	}, nil
}
