"""Opt-in real Flink checkpoint recovery test; run in an isolated streaming image.

Mount an empty writable directory at /validation. This deliberately writes a
batch before failing once after a checkpoint, then verifies complete replay.
The external writer is a file-based fault injector, not an OpenSearch mock.
"""
import json
import time
from pathlib import Path
from pyflink.common import Configuration, Types
from pyflink.datastream import StreamExecutionEnvironment, MapFunction
from pyflink.datastream.checkpoint_storage import FileSystemCheckpointStorage
from pyflink.common.restart_strategy import RestartStrategies
from streaming.jobs.projection import ProjectionFunction, projection_key, FAILURE_TAG, METRICS_TAG
from packages.contracts.proto.signal.v1 import signal_pb2
from packages.contracts.proto.streaming.v1 import streaming_pb2

class SlowInput(MapFunction):
    def map(self, value):
        time.sleep(3 if value == "" else 0.12)
        return bytes.fromhex(value)

class FaultWriter:
    def write_batch(self, documents):
        path = Path('/validation/written.ndjson')
        with path.open('a') as stream:
            for doc in documents:
                stream.write(doc.decode()+'\n')
        marker = Path('/validation/failed-once')
        checkpoints = list(Path('/validation/checkpoints').rglob('_metadata'))
        if not marker.exists() and checkpoints:
            marker.write_text(str(len(checkpoints)))
            raise RuntimeError('injected failure after external write before state clear')
        return [None] * len(documents)

def main():
    config=Configuration()
    config.set_string('python.fn-execution.bundle.size','1')
    config.set_string('python.executable','/usr/bin/python3')
    config.set_string('parallelism.default','1')
    env=StreamExecutionEnvironment.get_execution_environment(config)
    env.set_parallelism(1)
    env.enable_checkpointing(500)
    env.get_checkpoint_config().set_checkpoint_storage(FileSystemCheckpointStorage('file:///validation/checkpoints'))
    env.set_restart_strategy(RestartStrategies.fixed_delay_restart(2, 100))
    values=[]
    for i in range(100):
        values.append(streaming_pb2.AnalysisArtifact(
            schema_version='sysarmor.analysis.artifact/v1', tenant_id='t', analysis_scope_key='a',
            context=streaming_pb2.RecordContext(tenant_id='t',agent_id='a'),
            signal=signal_pb2.Signal(id=f's-{i}'),
        ).SerializeToString())
    byte_array=Types.PRIMITIVE_ARRAY(Types.BYTE())
    stream=env.from_collection([value.hex() for value in values] + [""],type_info=Types.STRING()).map(SlowInput(), output_type=byte_array)
    projected=stream.key_by(projection_key,key_type=Types.STRING()).process(
        ProjectionFunction(FaultWriter(),batch_size=10,interval_ms=500),output_type=byte_array)
    projected.get_side_output(FAILURE_TAG).map(lambda value: "failure").print()
    projected.get_side_output(METRICS_TAG).map(lambda value: "metric").print()
    output=list(projected.execute_and_collect())
    ids={json.loads(bytes(value))['id'] for value in output}
    written=[json.loads(value)['id'] for value in Path('/validation/written.ndjson').read_text().splitlines()]
    result={'confirmed_unique':len(ids),'written_unique':len(set(written)),
            'write_attempts':len(written),'failure_injected':Path('/validation/failed-once').exists(),
            'checkpoints_at_failure':int(Path('/validation/failed-once').read_text()) if Path('/validation/failed-once').exists() else 0}
    Path('/validation/result.json').write_text(json.dumps(result))
    print(json.dumps(result))
    assert ids=={f's-{i}' for i in range(100)}, result
    assert result['checkpoints_at_failure'] > 0, result


if __name__ == "__main__":
    main()
