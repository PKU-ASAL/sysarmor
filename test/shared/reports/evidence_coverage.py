#!/usr/bin/env python3
"""Check query-visible Event bodies, not inferred references or recorder coverage."""

import argparse
import json
from pathlib import Path
from detection_report import canonical_signal, signal_label_matches


def check(events, signals, incidents, expectations=None):
    references = set()
    for signal in signals:
        if signal.get('stage') in ('SIGNAL_STAGE_CONCLUSION', 'conclusion', 2):
            references.update(signal.get('event_refs', signal.get('eventRefs', [])))
    for incident in incidents:
        for edge in incident.get('evidence', {}).get('edges', []):
            references.update(edge.get('event_refs', edge.get('eventRefs', [])))
    references.discard('')
    available = {event.get('id') for event in events if event.get('id')}
    objectives = (expectations or {}).get('objectives', {})
    required = {identity for objective in objectives.values()
                for identity in objective.get('required_signals', [])}
    expected = [item for item in (expectations or {}).get('labels', {}).get('signals', [])
                if item.get('id') in required]
    normalized = [canonical_signal(signal) for signal in signals]
    missing_signals = [item['name'] for item in expected
                       if not any(signal_label_matches(item, signal) for signal in normalized)]
    evidence_expected = (expectations or {}).get('kind') == 'malicious' and any(
        objective.get('required_events') for objective in objectives.values())
    return {'required_events': len(references),
            'resolved_events': len(references & available),
            'missing_expected_signals': sorted(set(missing_signals)),
            'awaiting_evidence': bool(evidence_expected and not references),
            'missing_event_refs': sorted(references - available)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    parser.add_argument('--labels', type=Path)
    args = parser.parse_args()
    values = []
    for kind in ('events', 'signals', 'incidents'):
        path = args.directory / f'manager.{kind}.ndjson'
        values.append([json.loads(line) for line in path.read_text().splitlines() if line.strip()])
    expectations = None
    if args.labels:
        import yaml
        expectations = yaml.safe_load(args.labels.read_text())
    result = check(*values, expectations)
    print(json.dumps(result, sort_keys=True))
    raise SystemExit(1 if result['missing_event_refs'] or result['missing_expected_signals']
                     or result['awaiting_evidence'] else 0)


if __name__ == '__main__':
    main()
