"""Select existing facts after detection; never build graphs or run detectors."""

import json

from packages.contracts.proto.signal.v1 import signal_pb2
from packages.contracts.proto.streaming.v1 import streaming_pb2


def retain_evidence_events(observed_events, records, analysis):
    references = _references(records, analysis)
    if not references:
        return (), ()
    context = records[-1].context
    selected = {}
    for _, record in observed_events:
        if record.event.id not in references:
            continue
        if (record.context.tenant_id, record.context.agent_id) != (
            context.tenant_id, context.agent_id
        ):
            raise ValueError("evidence event belongs to a different tenant or agent")
        selected.setdefault(record.event.id, record)
    artifacts = tuple(_event_artifact(selected[key]) for key in sorted(selected))
    missing = references.keys() - selected.keys()
    return artifacts, _gaps(context, references, sorted(missing))


def _gaps(context, references, missing):
    gaps = []
    for offset in range(0, len(missing), 100):
        refs = missing[offset:offset + 100]
        gaps.append(streaming_pb2.DetectionFailure(
            telemetry=streaming_pb2.NormalizedTelemetry(
                schema_version="sysarmor.telemetry.normalized/v1", context=context,
            ),
            reason_code="evidence_event_unavailable",
            message=json.dumps({"missing_event_refs": refs, "conclusion_ids": {
                ref: sorted(references[ref]) for ref in refs
            }}),
            retryable=False,
        ))
    return tuple(gaps)


def _references(records, analysis):
    conclusions = [record.signal for record in records
                   if record.WhichOneof("payload") == "signal"]
    references = {}
    if analysis is not None:
        conclusions.extend(analysis.cloud_signals)
        for finding in analysis.findings:
            if finding.conclusion.stage != signal_pb2.SIGNAL_STAGE_CONCLUSION:
                continue
            conclusions.append(finding.conclusion)
            for edge in finding.evidence.edges:
                for ref in edge.event_refs:
                    if ref:
                        references.setdefault(ref, set()).add(finding.conclusion.id)
    for signal in conclusions:
        if signal.stage == signal_pb2.SIGNAL_STAGE_CONCLUSION:
            for ref in signal.event_refs:
                if ref:
                    references.setdefault(ref, set()).add(signal.id)
    return references


def _event_artifact(record):
    return streaming_pb2.AnalysisArtifact(
        schema_version="sysarmor.analysis.artifact/v1",
        tenant_id=record.context.tenant_id,
        analysis_scope_key=record.context.analysis_scope_key,
        observed_at_unix_nano=record.context.observed_at_unix_nano,
        context=record.context,
        event=record.event,
    )
