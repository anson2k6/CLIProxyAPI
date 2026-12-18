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
