package search

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	managerapp "github.com/sysarmor/sysarmor-next-project/apps/manager/internal/application/manager"
	telemetryapp "github.com/sysarmor/sysarmor-next-project/apps/manager/internal/application/manager/telemetry"
	domaintelemetry "github.com/sysarmor/sysarmor-next-project/apps/manager/internal/domain/telemetry"
	"github.com/sysarmor/sysarmor-next-project/apps/manager/internal/domain/tenant"
)

func TestSearchByPublicEventIDReturnsProjectedID(t *testing.T) {
	service := &searchServiceStub{documents: []domaintelemetry.IndexedDocument{{
		Index:    domaintelemetry.IndexEvents,
		Document: []byte("{\"id\":\"event-provider-probe-1\",\"tenant_id\":\"tenant-a\",\"agent_id\":\"provider-probe\"}"),
	}}}
	handler := NewHandler(Options{Service: service, Resolve: searchResolver(t)})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/search",
		strings.NewReader("{\"indexes\":[\"events-*\"],\"query\":\"event.id:event-provider-probe-1\",\"limit\":10}"))
	recorder := httptest.NewRecorder()
	handler.Search(recorder, request)

	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"total":1`) ||
		!strings.Contains(recorder.Body.String(), `"id":"event-provider-probe-1"`) ||
		!strings.Contains(recorder.Body.String(), `"event.id":"event-provider-probe-1"`) {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestSearchByPublicEventIDExcludesMismatchedID(t *testing.T) {
	service := &searchServiceStub{documents: []domaintelemetry.IndexedDocument{{
		Index:    domaintelemetry.IndexEvents,
		Document: []byte("{\"id\":\"event-other\",\"tenant_id\":\"tenant-a\"}"),
	}}}
	handler := NewHandler(Options{Service: service, Resolve: searchResolver(t)})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/search",
		strings.NewReader("{\"indexes\":[\"events-*\"],\"query\":\"event.id:event-provider-probe-1\",\"limit\":10}"))
	recorder := httptest.NewRecorder()
	handler.Search(recorder, request)

	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"total":0`) {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestSearchUsesAuthenticatedTenantAndPreservesResponse(t *testing.T) {
	service := &searchServiceStub{documents: []domaintelemetry.IndexedDocument{{
		Index:    domaintelemetry.IndexEvents,
		Document: []byte(`{"id":"event-a","tenant_id":"tenant-a","event":{"summary":"shell"}}`),
	}}}
	handler := NewHandler(Options{Service: service, Resolve: searchResolver(t)})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/search",
		strings.NewReader(`{"indexes":["events-*"],"query":"shell","limit":25}`))
	recorder := httptest.NewRecorder()
	handler.Search(recorder, request)

	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"total":1`) ||
		!strings.Contains(recorder.Body.String(), `"id":"event-a"`) {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if service.request.Actor.TenantID != "tenant-a" || len(service.query.Indexes) != 1 {
		t.Fatalf("request=%+v query=%+v", service.request, service.query)
	}
}

type searchServiceStub struct {
	request   managerapp.RequestContext
	query     telemetryapp.SearchQuery
	documents []domaintelemetry.IndexedDocument
}

func (stub *searchServiceStub) Search(_ context.Context, request managerapp.RequestContext, query telemetryapp.SearchQuery) ([]domaintelemetry.IndexedDocument, error) {
	stub.request, stub.query = request, query
	return stub.documents, nil
}

func searchResolver(t *testing.T) RequestContextResolver {
	t.Helper()
	tenantID, err := tenant.NewID("tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	return func(*http.Request) (managerapp.RequestContext, error) {
		return managerapp.RequestContext{Actor: tenant.Actor{Subject: "viewer-a", TenantID: tenantID,
			Roles: tenant.NewRoleSet(tenant.RoleViewer)}}, nil
	}
}

func TestDocumentMatchesAgentIDPublicFieldAgainstProjectedRootField(t *testing.T) {
	doc := map[string]any{"agent_id": "agent-a"}
	if !documentMatchesExact(doc, map[string]string{"agent.id": "agent-a"}) {
		t.Fatal("agent.id should match the projected agent_id field")
	}
	if documentMatchesExact(doc, map[string]string{"agent.id": "agent-b"}) {
		t.Fatal("agent.id must not match a different projected agent_id")
	}
}

func TestDocumentTimeFallsBackToObservedNanoseconds(t *testing.T) {
	doc, ok := decodeRawDocument(json.RawMessage(`{"observed_at_unix_nano":1795703934989864192}`))
	if !ok {
		t.Fatal("decodeRawDocument() failed")
	}
	want := time.Date(2026, time.November, 26, 14, 38, 54, 989864192, time.UTC)
	if got := documentTime(doc, "@timestamp"); !got.Equal(want) {
		t.Fatalf("documentTime() = %s, want %s", got, want)
	}
}
