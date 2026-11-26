# Windows Manager-managed detection content

`*.json` files in this directory are versioned content-update inputs, separate from the Agent's immutable bootstrap content under `content/default`. The Windows package includes these inputs under `content/manager-source`; they are not installed as defaults.

Sign each file with a content key trusted by the target Agent, then deliver the signed envelope to that Agent with Manager `content_update`. The Windows rule uses the already enabled `ruleset:cep-endpoint` ruleset ID, so existing assignments can load the additional Windows rule without changing the ruleset assignment. Keep each `metadata.id` stable and increment `metadata.version` whenever the content changes.

The process-name sets contain normalized names (without `.exe`) emitted by the Windows ETW mapper. The rule detects a Windows web runtime launching a shell within 30 seconds, with parent and lineage correlation.
