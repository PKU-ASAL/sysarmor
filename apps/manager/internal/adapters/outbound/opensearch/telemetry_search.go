package opensearch

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/sysarmor/sysarmor-next-project/apps/manager/internal/domain/failure"
	domaintelemetry "github.com/sysarmor/sysarmor-next-project/apps/manager/internal/domain/telemetry"
	"github.com/sysarmor/sysarmor-next-project/apps/manager/internal/domain/tenant"
	"github.com/sysarmor/sysarmor-next-project/apps/manager/internal/ports"
)

func (reader *TelemetryReader) Search(ctx context.Context, tenantID tenant.ID, filter ports.TelemetrySearchFilter) ([]domaintelemetry.IndexedDocument, error) {
	if tenantID.IsZero() {
		return nil, failure.New(failure.InvalidArgument, "tenant is required")
	}
	if reader == nil || reader.searcher == nil {
		return nil, failure.New(failure.Internal, "telemetry searcher is required")
	}
	exact := searchExactFields(filter.Exact)
	if filter.Index != domaintelemetry.IndexSignals {
		for _, field := range []string{"id", "behavior"} {
			if value, ok := filter.Exact[field]; ok {
				delete(exact, field+".keyword")
				exact[field] = value
			}
		}
	}
	exact["tenant_id"] = tenantID.String()
	raw, err := reader.searcher.Search(ctx, SearchRequest{Index: searchIndex(filter.Index), Size: filter.Limit,
		Offset: max(filter.Offset, 0), Query: filter.Query, Exact: exact, TimeField: filter.TimeField,
		TimeFrom: filter.TimeFrom, TimeTo: filter.TimeTo, SortField: filter.SortField, SortDesc: filter.SortDesc})
	if err != nil {
		return nil, failure.New(failure.RetryableDependency, fmt.Sprintf("search telemetry: %v", err))
	}
	result := make([]domaintelemetry.IndexedDocument, 0, len(raw))
	for _, item := range raw {
		if documentTenant(item) != tenantID.String() {
			continue
		}
		result = append(result, domaintelemetry.IndexedDocument{Index: filter.Index,
			Document: domaintelemetry.Document(item).Clone()})
	}
	return result, nil
}

func searchIndex(index domaintelemetry.Index) string {
	if index == domaintelemetry.IndexSignals {
		return SignalsReadAlias
	}
	return EventsReadAlias
}

func searchExactFields(values map[string]string) map[string]string {
	result := make(map[string]string, len(values)+1)
	for field, value := range values {
		// The public search schema exposes agent.id and event.id, while projected
		// telemetry documents persist them as root-level agent_id and id fields.
		if field == "event.id" {
			result["id"] = value
			continue
		}
		if field == "agent.id" {
			field = "agent_id"
		}
		if field != "@timestamp" && field != "tenant_id" {
			field += ".keyword"
		}
		result[field] = value
	}
	return result
}

func documentTenant(raw []byte) string {
	var document struct {
		TenantID string `json:"tenant_id"`
	}
	if json.Unmarshal(raw, &document) != nil {
		return ""
	}
	return document.TenantID
}
