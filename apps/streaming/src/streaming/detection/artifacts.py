"""Build analysis artifacts without deciding which detector should run."""

from packages.contracts.proto.streaming.v1 import streaming_pb2


def analysis_artifacts(context, observed_ns, result, direct_signal=None) -> list:
    artifacts = []
    if direct_signal is not None:
        artifacts.append(
            streaming_pb2.AnalysisArtifact(
                schema_version="sysarmor.analysis.artifact/v1",
                tenant_id=context.tenant_id,
                analysis_scope_key=context.analysis_scope_key,
                observed_at_unix_nano=observed_ns,
                context=context,
                signal=direct_signal,
            )
        )
    if result is None:
        return artifacts
    for signal in result.cloud_signals:
        artifacts.append(
            streaming_pb2.AnalysisArtifact(
                schema_version="sysarmor.analysis.artifact/v1",
                tenant_id=context.tenant_id,
                analysis_scope_key=context.analysis_scope_key,
                observed_at_unix_nano=observed_ns,
                context=context,
                signal=signal,
            )
        )
    for incident in result.incidents:
        artifacts.append(
            streaming_pb2.AnalysisArtifact(
                schema_version="sysarmor.analysis.artifact/v1",
                tenant_id=context.tenant_id,
                analysis_scope_key=context.analysis_scope_key,
                observed_at_unix_nano=observed_ns,
                context=context,
                incident=incident,
            )
        )
    return artifacts


def artifact_id(artifact) -> str:
    payload = artifact.WhichOneof("payload")
    return artifact.signal.id if payload == "signal" else artifact.incident.id
