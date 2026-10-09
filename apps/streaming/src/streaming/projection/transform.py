import json
from datetime import datetime, timezone

from google.protobuf.json_format import MessageToDict
from packages.contracts.proto.streaming.v1 import streaming_pb2


def project_artifact(value: bytes) -> bytes:
    artifact = streaming_pb2.AnalysisArtifact.FromString(value)
    payload = artifact.WhichOneof("payload")
    if payload not in {"signal", "incident", "event"}:
        raise ValueError("analysis artifact payload is required")
    if payload == "event":
        _validate_event(artifact)
    document = MessageToDict(
        getattr(artifact, payload),
        preserving_proto_field_name=True,
    )
    document["id"] = document.get("id", "")
    document["tenant_id"] = artifact.tenant_id
    document["analysis_scope_key"] = artifact.analysis_scope_key
    document["observed_at_unix_nano"] = artifact.observed_at_unix_nano
    document["projection_kind"] = payload
    document["agent_id"] = artifact.context.agent_id
    document["batch_id"] = artifact.context.batch_id
    document["event_sequence"] = artifact.context.record_sequence
    if payload == "event":
        timestamp = artifact.event.occurred_at_ns or artifact.context.observed_at_unix_nano
        seconds, nanos = divmod(timestamp, 1_000_000_000)
        document["@timestamp"] = (
            datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
            + f".{nanos:09d}Z"
        )
    if payload == "signal":
        subjects = [
            entity.key for entity in artifact.signal.entities
            if entity.kind == "process" and entity.role == "subject"
        ]
        document["subject_id"] = subjects[0] if len(subjects) == 1 else ""
        document["trigger_event_id"] = artifact.signal.event_refs[-1] if artifact.signal.event_refs else ""
    return json.dumps(document, separators=(",", ":"), sort_keys=True).encode()


def _validate_event(artifact):
    event, context = artifact.event, artifact.context
    if not artifact.tenant_id or not context.agent_id or not event.id:
        raise ValueError("event projection requires tenant, agent and event identity")
    if context.tenant_id != artifact.tenant_id or event.tenant_id != artifact.tenant_id:
        raise ValueError("event projection tenant mismatch")
    if event.agent_id and event.agent_id != context.agent_id:
        raise ValueError("event projection agent mismatch")
    if (event.occurred_at_ns or context.observed_at_unix_nano) <= 0:
        raise ValueError("event projection timestamp is required")
