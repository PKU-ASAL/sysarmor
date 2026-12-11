# SysArmor

English | [简体中文](README.zh-CN.md)

SysArmor is an endpoint security and correlation system for Linux. The Agent runs standalone by default and owns local collection, detection, and bounded persistence. After enrollment, the management platform adds centralized policy, durable upload, entity-graph correlation, investigation, and response orchestration.

The project is under active development and is intended for development, evaluation, and testing. Interfaces and deployment procedures may change before a stable release.

## Design Principles

- **Dynamic defense:** one control plane adjusts collection, detection, telemetry, and response as the threat and environment change.
- **Efficiency balance:** Event, Signal, Evidence, and Incident progressively retain security meaning under explicit CPU, memory, disk, and network budgets.
- **Endpoint-cloud collaboration:** the endpoint performs low-latency filtering and detection; the platform correlates history and entity graphs within tenant, scope, and time boundaries.

The canonical principles and current-versus-target boundaries are documented in [Design Principles](docs/design/principles.md). The [Security Data Model](docs/concepts/security-data-model.md) defines Event, Signal, Evidence, and Incident.

## Architecture

```mermaid
flowchart LR
  subgraph Endpoint["Linux endpoint"]
    Sensor["Managed sensor"] --> Agent["SysArmor Agent"]
    Agent --> Local["Event + Endpoint Signal<br/>Bounded local state"]
  end

  subgraph Platform["Management platform"]
    Gateway["Authenticated Gateway"] --> Kafka
    Kafka --> Flink["Flink<br/>Normalize / Detection / Projection"]
    Flink --> Search["OpenSearch<br/>Event / Signal / Evidence / Incident"]
    Search -->|"Queries"| Manager["Manager API"]
    Console["Web Console"] --> Manager
    Manager --> ControlDB["PostgreSQL<br/>Control-plane state"]
    ControlDB -.->|"Pending control"| Gateway
  end

  Agent -->|"DataBatch / mTLS"| Gateway
  Gateway -->|"Control stream"| Agent
```

The Agent continues local collection, detection, and queries while unenrolled or disconnected. Enrollment adds upload and control without creating a second endpoint data path. See [System Architecture](docs/architecture/overview.md).

Cloud-side streaming runs in `apps/streaming` as three PyFlink jobs: Normalize, Detection, and
Projection. Detection includes the built-in `rule-correlation-v1` and `nodlink` Detectors;
Nodlink consumes endpoint Model Candidate Signals and emits per-Campaign Findings with evidence
subgraphs. See the [Detector development guide](docs/guides/detector-development.md) and [detection
concepts](docs/concepts/detection.md).

Cloud Detection also exports per-Detector timing, `graph_rebuild_calls`, and path-cache metrics. See the [detection performance review](docs/guides/detection-performance-review.md).

### Core components

| Component | Responsibility |
|---|---|
| Agent | Endpoint collection, detection, and bounded local state; runs standalone by default |
| Gateway | mTLS identity, `DataBatch` ingestion, bidirectional control stream |
| Kafka | Durable hand-off between ingest and streaming |
| Flink (Normalize / Detection / Projection) | Normalization, stateful correlation, deterministic projection |
| OpenSearch | Query projection of Event / Signal / Evidence / Incident |
| Manager | Enrollment, policy, response, query, and audit APIs |
| PostgreSQL | Control-plane state (identity, policy, enrollment, audit) |
| Redis | Gateway short-lived session state |
| Web Console (BFF) | Session-authenticated UI proxying to Manager |

## Requirements

- **Architecture:** x86_64 (amd64) only. aarch64/arm64 is not currently supported because the managed Tetragon sensor ships an amd64-only bundle (`TETRAGON_ARCH=amd64` in `deployments/sensors/tetragon/bundle.env`); the Go binaries are also released as `linux-amd64`.
- **OS:** Linux. The standalone Agent installer additionally requires systemd and root privileges.
- **Kernel:** real sensor collection requires BTF (`/sys/kernel/btf/vmlinux`) and eBPF (`/sys/fs/bpf`).
- **Toolchain:** Go 1.26+, `make`, `curl`, and OpenSSL.
- **Platform (optional):** Docker and Docker Compose. `make deploy` additionally requires the `SYSARMOR_POSTGRES_PASSWORD` and `SYSARMOR_S3_SECRET_KEY` environment variables (or a `.env` file).
- **Streaming (optional):** Python 3.10–3.11 and `uv`.

The Agent runs standalone on the endpoint; the platform is optional. See [Deployment](docs/operations/deployment.md) for the full support matrix and prerequisites.

## Quickstart

On a systemd-based x86_64 Linux host:

```bash
make install-agent
sudo sysarmorctl agent health
sudo sysarmorctl event watch --include-recent
sudo sysarmorctl signal watch --include-recent
```

You can also select a release on the [Forgejo Releases](https://git.pku.edu.cn/oslab/sysarmor/releases)
page and run the exact install command shown on that release.
Release candidates are marked as pre-releases and become stable releases after acceptance. Public packages
install in standalone mode by default and expose a `linux-container` profile for image builds. See
[Deployment](docs/operations/deployment.md) for verification, platform limits, and offline distribution
constraints.

See [Quickstart](docs/quickstart.md) for prerequisites, verification, and next steps.

## Development And Testing

```bash
make build-binary
make test-unit
make test-streaming
make test-nodlink-replay
make nodlink-replay EVENTS=test/.results/<run>/events.scope.ndjson SIGNALS=test/.results/<run>/signals.scope.ndjson OUTPUT=/tmp/nodlink-replay
make test-doctor
make test-performance DOMAIN=endpoint PROFILE=medium
make test-help
```

`make test-streaming` and `make test-nodlink-replay` run the PyFlink and Nodlink tests with `pytest`; ensure `pytest` is available in your Python environment (the streaming project manages Python via `uv`, but does not yet declare `pytest` as a dependency).

Functional, Detection, and Performance suites answer different questions and do not substitute for each other. See [Testing](docs/contributing/testing.md).

## Documentation

- [Documentation home](docs/README.md)
- [Security data model](docs/concepts/security-data-model.md)
- [Design principles](docs/design/principles.md)
- [System architecture](docs/architecture/overview.md)
- [Policy guide](docs/guides/policy.md)
- [Agent management](docs/guides/agent-management.md)
- [Investigation guide](docs/guides/investigation.md)
- [Deployment](docs/operations/deployment.md)
- [Configuration reference](docs/reference/configuration.md)
- [API reference](docs/reference/api.md)
- [CLI reference](docs/reference/cli.md)
- [Contributing](CONTRIBUTING.md)
- [Testing](docs/contributing/testing.md)

## License

SysArmor is licensed under the [Mulan Permissive Software License, Version 2](LICENSE) (`MulanPSL-2.0`). Third-party components remain subject to their respective licenses.
