package runtime

import (
	"fmt"
	"strings"

	detectionadapter "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/adapters/detection"
	policymodel "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/domain/policy"
)

func (r *policyRuntime) applyStartupDetection(policy policymodel.Policy) error {
	policy = policymodel.Normalize(policy)
	engine, report := detectionadapter.NewWithRuntimeLimits(
		policy.Detection, r.currentCollectionIntent(), r.detectionContentSnapshot(), r.detectionLimits(),
	)
	if report.Status == "rejected" {
		r.setDetectionStatus(policy, report, r.contentStore().Snapshot())
		return fmt.Errorf("%s: %s", report.Message, strings.Join(report.Details, "; "))
	}
	r.setPolicy(policy)
	r.setDetection(engine)
	r.setDetectionStatus(policy, report, r.contentStore().Snapshot())
	return nil
}
