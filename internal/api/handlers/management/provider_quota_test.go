package management

import "testing"

// Payloads below are trimmed copies of real provider responses.

func TestParseClaudeQuota(t *testing.T) {
	body := []byte(`{"five_hour":null,"seven_day":{"utilization":39.0,"resets_at":"2026-12-22T04:00:00+00:00"},"seven_day_opus":null,"limits":[{"kind":"weekly_all","percent_precise":39.0,"resets_at":"2026-12-22T04:00:00+00:00","scope":null},{"kind":"weekly_scoped","percent_precise":0.0,"resets_at":"2026-12-22T04:00:00+00:00","scope":{"model":{"id":null,"display_name":"Fable"}}}]}`)
	var q ProviderQuota
	if err := parseClaudeQuota(body, &q); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(q.Windows) != 2 {
		t.Fatalf("windows = %+v", q.Windows)
	}
	if q.Windows[0].Label != "Weekly" || *q.Windows[0].UsedPercent != 39 || q.Windows[0].ResetsAt != "2026-12-22T04:00:00+00:00" {
		t.Fatalf("weekly window = %+v", q.Windows[0])
	}
	if q.Windows[1].Label != "Weekly (Fable)" || *q.Windows[1].UsedPercent != 0 {
		t.Fatalf("fable window = %+v", q.Windows[1])
	}
}

func TestParseCodexQuota(t *testing.T) {
	body := []byte(`{"plan_type":"team","rate_limit":{"allowed":true,"primary_window":{"used_percent":39,"limit_window_seconds":18000,"reset_at":1797604711},"secondary_window":{"used_percent":22,"limit_window_seconds":604800,"reset_at":1798172588}}}`)
	var q ProviderQuota
	if err := parseCodexQuota(body, &q); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if q.Plan != "team" || len(q.Windows) != 2 {
		t.Fatalf("quota = %+v", q)
	}
	if q.Windows[0].Label != "5-hour" || *q.Windows[0].UsedPercent != 39 || q.Windows[0].ResetsAt != "2026-12-18T14:38:31Z" {
		t.Fatalf("primary = %+v", q.Windows[0])
	}
	if q.Windows[1].Label != "Weekly" || *q.Windows[1].UsedPercent != 22 {
		t.Fatalf("secondary = %+v", q.Windows[1])
	}
}

func TestParseXAIQuota(t *testing.T) {
	body := []byte(`{"config":{"currentPeriod":{"type":"USAGE_PERIOD_TYPE_WEEKLY","start":"2026-12-12T15:39:27.432+00:00","end":"2026-12-19T15:39:27.432+00:00"},"creditUsagePercent":61.0}}`)
	var q ProviderQuota
	if err := parseXAIQuota(body, &q); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(q.Windows) != 1 || q.Windows[0].Label != "Weekly credits" || *q.Windows[0].UsedPercent != 61 || q.Windows[0].ResetsAt != "2026-12-19T15:39:27.432+00:00" {
		t.Fatalf("windows = %+v", q.Windows)
	}
}

func TestParseAntigravityQuota(t *testing.T) {
	body := []byte(`{"groups":[{"displayName":"Gemini Models","buckets":[{"bucketId":"gemini-weekly","window":"weekly","resetTime":"2026-12-22T09:14:32Z","remainingFraction":0.75}]}]}`)
	var q ProviderQuota
	if err := parseAntigravityQuota(body, &q); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(q.Windows) != 1 || q.Windows[0].Label != "Gemini Models (weekly)" || *q.Windows[0].UsedPercent != 25 || q.Windows[0].ResetsAt != "2026-12-22T09:14:32Z" {
		t.Fatalf("windows = %+v", q.Windows)
	}
}

func TestParseXAIQuotaOmittedZeroPercent(t *testing.T) {
	body := []byte(`{"config":{"currentPeriod":{"type":"USAGE_PERIOD_TYPE_WEEKLY","start":"2026-12-17T16:56:47.600685+00:00","end":"2026-12-24T16:56:47.600685+00:00"},"onDemandCap":{"val":0}}}`)
	var q ProviderQuota
	if err := parseXAIQuota(body, &q); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(q.Windows) != 1 || *q.Windows[0].UsedPercent != 0 || q.Windows[0].ResetsAt != "2026-12-24T16:56:47.600685+00:00" {
		t.Fatalf("windows = %+v", q.Windows)
	}
}

func TestParseClaudeQuotaDetails(t *testing.T) {
	body := []byte(`{"five_hour":null,"seven_day":{"utilization":44.0,"utilization_precise":43.5,"resets_at":"2026-12-22T04:00:00+00:00"},"extra_usage":{"is_enabled":false,"monthly_limit":null,"used_credits":null},"seven_day_breakdown":{"rows":[{"key":"claude_code","display_name":"Claude Code","percent":100,"percent_of_limit":44},{"key":"chat","display_name":"Chats","percent":0,"percent_of_limit":0}]}}`)
	var q ProviderQuota
	if err := parseClaudeQuota(body, &q); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(q.Windows) != 1 || *q.Windows[0].UsedPercent != 43.5 {
		t.Fatalf("windows = %+v", q.Windows)
	}
	want := []ProviderQuotaDetail{{"Weekly used by Claude Code", "44% of limit"}, {"Extra usage", "Off"}}
	if len(q.Details) != len(want) || q.Details[0] != want[0] || q.Details[1] != want[1] {
		t.Fatalf("details = %+v", q.Details)
	}
}

func TestParseClaudeProfile(t *testing.T) {
	body := []byte(`{"account":{"email":"a@example.com","has_claude_max":true},"organization":{"organization_type":"claude_max","billing_type":"stripe_subscription","rate_limit_tier":"default_claude_max_20x","subscription_status":"active","subscription_created_at":"2026-10-30T17:14:37.795774Z","plan_display_name":"Ultra"}}`)
	var q ProviderQuota
	if err := parseClaudeProfile(body, &q); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if q.Plan != "Ultra" {
		t.Fatalf("plan = %q", q.Plan)
	}
	want := []ProviderQuotaDetail{{"Rate limit tier", "default_claude_max_20x"}, {"Subscription", "active since 2026-10-30"}}
	if len(q.Details) != len(want) || q.Details[0] != want[0] || q.Details[1] != want[1] {
		t.Fatalf("details = %+v", q.Details)
	}
}

func TestParseCodexQuotaDetails(t *testing.T) {
	body := []byte(`{"plan_type":"free","rate_limit":{"allowed":true,"limit_reached":false,"primary_window":{"used_percent":0,"limit_window_seconds":2592000,"reset_after_seconds":2592000,"reset_at":1800253387},"secondary_window":null},"credits":{"has_credits":false,"unlimited":false,"overage_limit_reached":false,"balance":null}}`)
	var q ProviderQuota
	if err := parseCodexQuota(body, &q); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if q.Plan != "free" || len(q.Windows) != 1 || q.Windows[0].Label != "Monthly" {
		t.Fatalf("quota = %+v", q)
	}
	want := []ProviderQuotaDetail{{"Limit reached", "No"}, {"Credits", "None"}}
	if len(q.Details) != len(want) || q.Details[0] != want[0] || q.Details[1] != want[1] {
		t.Fatalf("details = %+v", q.Details)
	}
}

func TestFetchProviderQuotaClaudeReadsProfile(t *testing.T) {
	var urls []string
	q := fetchProviderQuota(quotaCredential{Provider: "claude", Account: "a@example.com"}, func(req quotaRequest) (int, []byte, error) {
		urls = append(urls, req.URL)
		if req.URL == claudeProfileURL {
			return 200, []byte(`{"organization":{"plan_display_name":"Ultra"}}`), nil
		}
		return 200, []byte(`{"seven_day":{"utilization":10,"resets_at":"2026-12-22T04:00:00+00:00"}}`), nil
	})
	if len(urls) != 2 || urls[1] != claudeProfileURL {
		t.Fatalf("urls = %v", urls)
	}
	if q.Plan != "Ultra" || len(q.Windows) != 1 || q.Error != "" {
		t.Fatalf("quota = %+v", q)
	}
}
