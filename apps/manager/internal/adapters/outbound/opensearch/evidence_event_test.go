package opensearch

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/sysarmor/sysarmor-next-project/apps/manager/internal/domain/tenant"
	"github.com/sysarmor/sysarmor-next-project/apps/manager/internal/ports"
)

func TestAnalysisReadsRetainedEventProjection(t *testing.T) {
	document := json.RawMessage(`{"id":"event-a","tenant_id":"tenant-a","agent_id":"agent-a","behavior":"file.write","occurred_at_ns":"1000000123","subject_proc":{"stable_id":"process-a"},"@timestamp":"1970-01-01T00:00:01.000000123Z","projection_kind":"event","analysis_scope_key":"agent-a","batch_id":"batch-old","event_sequence":42,"observed_at_unix_nano":1000000123}`)
	searcher := &analysisPageSearcherStub{pages: []SearchPage{{Hits: []SearchHit{{Source: document, Sort: []any{"a"}}}}}}
	values, err := NewAnalysisTelemetryReader(searcher).Events(context.Background(), tenant.ID("tenant-a"), ports.AnalysisEventFilter{AgentID: "agent-a"})
	if err != nil {
		t.Fatal(err)
	}
	if len(values) != 1 || values[0].ID != "event-a" {
		t.Fatalf("events = %+v", values)
	}
	if searcher.requests[0].Exact["agent_id.keyword"] != "agent-a" {
		t.Fatalf("agent filter must use the event mapping keyword field: %+v", searcher.requests[0].Exact)
	}
}

func TestRetainedEventSearchUsesMappedKeywordFields(t *testing.T) {
	searcher := &telemetryQuerySearcherStub{}
	_, err := NewTelemetryReader(searcher).Search(context.Background(), tenant.ID("tenant-a"), ports.TelemetrySearchFilter{
		Exact: map[string]string{"id": "event-a", "behavior": "file.write"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if searcher.request.Exact["id"] != "event-a" || searcher.request.Exact["behavior"] != "file.write" {
		t.Fatalf("query misses keyword mapping: %+v", searcher.request.Exact)
	}
}
