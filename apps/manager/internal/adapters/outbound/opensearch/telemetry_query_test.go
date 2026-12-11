package opensearch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/sysarmor/sysarmor-next-project/apps/manager/internal/domain/failure"
	domaintelemetry "github.com/sysarmor/sysarmor-next-project/apps/manager/internal/domain/telemetry"
	"github.com/sysarmor/sysarmor-next-project/apps/manager/internal/domain/tenant"
	"github.com/sysarmor/sysarmor-next-project/apps/manager/internal/ports"
)

func TestTelemetryReaderScopesAndFiltersEventsByTenant(t *testing.T) {
	searcher := &telemetryQuerySearcherStub{documents: []json.RawMessage{
		json.RawMessage(`{"id":"event-a","tenant_id":"tenant-a","behavior":"process.exec","labels":{"env":"prod"}}`),
		json.RawMessage(`{"id":"event-b","tenant_id":"tenant-b","behavior":"process.exec","labels":{"env":"prod"}}`),
	}}
	reader := NewTelemetryReader(searcher)
	result, err := reader.Events(context.Background(), tenant.ID("tenant-a"), ports.EventFilter{
		Labels: map[string]string{"env": "prod"}, Behavior: "process.exec", Limit: 25, Offset: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result) != 1 || searcher.request.Exact["tenant_id"] != "tenant-a" || searcher.request.Size != 25 || searcher.request.Offset != 5 {
		t.Fatalf("result=%q request=%+v", result, searcher.request)
	}
}

func TestTelemetryReaderRequiresTenant(t *testing.T) {
	searcher := &telemetryQuerySearcherStub{}
	reader := NewTelemetryReader(searcher)
	_, err := reader.Events(context.Background(), tenant.ID(""), ports.EventFilter{})
	if failure.KindOf(err) != failure.InvalidArgument || searcher.calls != 0 {
		t.Fatalf("kind=%v error=%v calls=%d", failure.KindOf(err), err, searcher.calls)
	}
}

func TestTelemetryReaderClassifiesSearchFailureAsRetryableDependency(t *testing.T) {
	reader := NewTelemetryReader(&telemetryQuerySearcherStub{err: errors.New("unavailable")})
	_, err := reader.Events(context.Background(), tenant.ID("tenant-a"), ports.EventFilter{})
	if failure.KindOf(err) != failure.RetryableDependency {
		t.Fatalf("kind=%v error=%v", failure.KindOf(err), err)
	}
}

func TestTelemetryReaderFiltersSignalsAndIncidents(t *testing.T) {
	searcher := &telemetryQuerySearcherStub{documents: []json.RawMessage{
		json.RawMessage(`{"id":"signal-a","tenant_id":"tenant-a","where":"SIGNAL_WHERE_ENDPOINT","stage":"SIGNAL_STAGE_CONCLUSION"}`),
		json.RawMessage(`{"id":"signal-b","tenant_id":"tenant-a","where":"SIGNAL_WHERE_CLOUD","stage":"SIGNAL_STAGE_CONCLUSION"}`),
	}}
	reader := NewTelemetryReader(searcher)
	stage := domaintelemetry.SignalStageConclusion
	signals, err := reader.Signals(context.Background(), tenant.ID("tenant-a"), ports.SignalFilter{
		Layer: "endpoint", Stage: &stage,
	})
	if err != nil || len(signals) != 1 || searcher.request.Exact["stage"] != "SIGNAL_STAGE_CONCLUSION" {
		t.Fatalf("signals=%q request=%+v error=%v", signals, searcher.request, err)
	}
	searcher.documents = []json.RawMessage{
		json.RawMessage(`{"id":"incident-a","tenant_id":"tenant-a"}`),
		json.RawMessage(`{"id":"incident-b","tenant_id":"tenant-a"}`),
	}
	incidents, err := reader.Incidents(context.Background(), tenant.ID("tenant-a"), ports.IncidentFilter{ID: "incident-a"})
	if err != nil || len(incidents) != 1 || searcher.request.Exact["id"] != "incident-a" {
		t.Fatalf("incidents=%q request=%+v error=%v", incidents, searcher.request, err)
	}
}

func TestTelemetryReaderSummarizesTenantIncidents(t *testing.T) {
	searcher := &telemetryQuerySearcherStub{documents: []json.RawMessage{
		json.RawMessage(`{"id":"critical","tenant_id":"tenant-a","severity":95}`),
		json.RawMessage(`{"id":"high","tenant_id":"tenant-a","severity":75}`),
		json.RawMessage(`{"id":"medium","tenant_id":"tenant-a","severity":45}`),
		json.RawMessage(`{"id":"other","tenant_id":"tenant-b","severity":95}`),
	}}
	reader := NewTelemetryReader(searcher)
	summary, err := reader.IncidentOverview(context.Background(), tenant.ID("tenant-a"))
	if err != nil {
		t.Fatal(err)
	}
	if summary.Open != 3 || summary.Critical != 1 || summary.High != 1 || summary.Medium != 1 ||
		searcher.request.Exact["tenant_id"] != "tenant-a" {
		t.Fatalf("summary=%+v request=%+v", summary, searcher.request)
	}
}

func TestTelemetrySearchReaderMapsPublicEventIDToProjectedRootID(t *testing.T) {
	searcher := &telemetryQuerySearcherStub{documents: []json.RawMessage{
		json.RawMessage(`{"id":"event-provider-probe-1","tenant_id":"tenant-a"}`),
	}}
	reader := NewTelemetryReader(searcher)
	result, err := reader.Search(context.Background(), tenant.ID("tenant-a"), ports.TelemetrySearchFilter{
		Index: domaintelemetry.IndexEvents, Exact: map[string]string{"event.id": "event-provider-probe-1"}, Limit: 10,
	})
	if err != nil || len(result) != 1 || searcher.request.Exact["id"] != "event-provider-probe-1" {
		t.Fatalf("result=%+v request=%+v error=%v", result, searcher.request, err)
	}
}

func TestTelemetrySearchReaderMapsFieldsAndFiltersTenant(t *testing.T) {
	searcher := &telemetryQuerySearcherStub{documents: []json.RawMessage{
		json.RawMessage(`{"id":"event-a","tenant_id":"tenant-a"}`),
		json.RawMessage(`{"id":"event-b","tenant_id":"tenant-b"}`),
	}}
	reader := NewTelemetryReader(searcher)
	result, err := reader.Search(context.Background(), tenant.ID("tenant-a"), ports.TelemetrySearchFilter{
		Index: domaintelemetry.IndexEvents, Exact: map[string]string{"event.action": "exec"}, Limit: 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result) != 1 || result[0].Index != domaintelemetry.IndexEvents ||
		searcher.request.Exact["tenant_id"] != "tenant-a" || searcher.request.Exact["event.action.keyword"] != "exec" {
		t.Fatalf("result=%+v request=%+v", result, searcher.request)
	}
}

type telemetryQuerySearcherStub struct {
	request   SearchRequest
	documents []json.RawMessage
	err       error
	calls     int
}

func (stub *telemetryQuerySearcherStub) Search(_ context.Context, request SearchRequest) ([]json.RawMessage, error) {
	stub.request = request
	stub.calls++
	return stub.documents, stub.err
}

func TestTelemetrySearchReaderMapsPublicAgentIDToProjectedField(t *testing.T) {
	searcher := &telemetryQuerySearcherStub{documents: []json.RawMessage{
		json.RawMessage(`{"id":"signal-a","tenant_id":"tenant-a","agent_id":"agent-a"}`),
	}}
	reader := NewTelemetryReader(searcher)
	result, err := reader.Search(context.Background(), tenant.ID("tenant-a"), ports.TelemetrySearchFilter{
		Index: domaintelemetry.IndexSignals, Exact: map[string]string{"agent.id": "agent-a"}, Limit: 10,
	})
	if err != nil || len(result) != 1 || searcher.request.Exact["agent_id.keyword"] != "agent-a" {
		t.Fatalf("result=%+v request=%+v error=%v", result, searcher.request, err)
	}
}

func TestSignalTimeRangeMapsPublicTimestampToObservedNanoseconds(t *testing.T) {
	from := time.Date(2026, time.November, 26, 14, 38, 30, 0, time.UTC)
	to := time.Date(2026, time.November, 26, 16, 0, 0, 0, time.UTC)
	got := timeRangeFilter(SearchRequest{
		Index: SignalsReadAlias, TimeField: "@timestamp",
		TimeFrom: from.Format(time.RFC3339Nano), TimeTo: to.Format(time.RFC3339Nano),
	})
	want := map[string]any{"range": map[string]any{"observed_at_unix_nano": map[string]any{
		"gte": fmt.Sprint(from.UnixNano()), "lte": fmt.Sprint(to.UnixNano()),
	}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("timeRangeFilter() = %#v, want %#v", got, want)
	}
}
