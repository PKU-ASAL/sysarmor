# Docker Manager integration development notes

The Docker provider runs a shared host SysArmor Agent. Docker containers do not
carry separate Manager enrollments; Sysbox configures the host Agent and
attributes provider actions to that host endpoint. Keep enrollment identity and
policy scope tied to the task Agent selected by the test.

The gateway preserves the signal's Agent identity when forwarding a human
response. OpenSearch projection and Manager search are separate stages, so a
successful projection alone is not proof that Manager returned the expected
alert for the intended Agent.

Run the focused SysArmor checks with:

```sh
./scripts/test-manager-docker-integration.sh
```

This script compiles/tests the gateway and response-signal adapter packages. It
does not start Manager, OpenSearch, Kafka, or a Docker workload. The live
acceptance must separately check baseline alert, manual policy assignment,
Agent ACK, changed event outcome, rollback ACK, and restored alert.
