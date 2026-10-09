"""Synchronous bulk transport; pending writes belong to Flink managed state."""

import hashlib
import json
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


class OpenSearchProjector:
    def __init__(self, base_url: str, timeout_seconds: float = 10.0):
        self._base_url = base_url.rstrip('/')
        self._timeout = timeout_seconds

    def write_batch(self, documents: list[bytes]) -> list[str | None]:
        if not documents:
            return []
        request = Request(
            f'{self._base_url}/_bulk', data=b''.join(bulk_entry(doc) for doc in documents),
            method='POST', headers={'Content-Type': 'application/x-ndjson'},
        )
        try:
            with urlopen(request, timeout=self._timeout) as response:
                if not 200 <= response.status < 300:
                    raise RuntimeError(f'OpenSearch projection status {response.status}')
                payload = json.loads(response.read())
            return _results(payload, len(documents))
        except (HTTPError, URLError, OSError, ValueError) as error:
            raise RuntimeError('OpenSearch projection request failed') from error


def bulk_entry(document: bytes) -> bytes:
    payload = json.loads(document)
    kind, identity = payload.get('projection_kind'), payload.get('id', '')
    if not isinstance(identity, str) or not identity.strip():
        raise ValueError('projected document id is required')
    if kind == 'event':
        tenant, agent = payload.get('tenant_id'), payload.get('agent_id')
        if not tenant or not agent:
            raise ValueError('event projection requires tenant and agent')
        material = json.dumps([tenant, agent, identity], separators=(',', ':')).encode()
        identity = 'event:' + hashlib.sha256(material).hexdigest()
    action = {'index': {'_index': _index_for(kind), '_id': identity}}
    return json.dumps(action, separators=(',', ':')).encode() + b'\n' + document + b'\n'


def _results(payload, count):
    items = payload.get('items') if isinstance(payload, dict) else None
    if not isinstance(items, list) or len(items) != count:
        raise RuntimeError('OpenSearch bulk response does not match request')
    results = []
    for item in items:
        result = item.get('index', {}) if isinstance(item, dict) else {}
        status = result.get('status')
        if not isinstance(status, int):
            raise RuntimeError('OpenSearch bulk item status is missing')
        if status in {401, 403, 404, 408, 429} or status >= 500:
            raise RuntimeError(f'OpenSearch bulk retryable status {status}')
        if 200 <= status < 300:
            results.append(None)
        else:
            results.append(json.dumps(result, sort_keys=True))
    return results


def _index_for(kind: str) -> str:
    if kind in {'signal', 'incident', 'event'}:
        return f'sysarmor-{kind}s-write'
    raise ValueError('unsupported projected document kind')
