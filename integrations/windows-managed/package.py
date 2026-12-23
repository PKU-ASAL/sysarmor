#!/usr/bin/env python3
"""Package the Windows Agent, ETW collector, installer, and pinned policy."""

import argparse
import base64
import hashlib
import io
import json
from pathlib import Path
import zipfile

PLACEHOLDER = "__ARCHIVE_SHA256__"
CONTENT_TRUST_PLACEHOLDER = "__CONTENT_TRUST_KEYS__"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--agent", type=Path, required=True)
    parser.add_argument("--ctl", type=Path, required=True)
    parser.add_argument("--etw-publish", type=Path, required=True)
    parser.add_argument("--etw-installer", type=Path, required=True)
    parser.add_argument("--managed-installer", type=Path, required=True)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--content-default", type=Path, required=True)
    parser.add_argument("--content-managed", type=Path, default=Path(__file__).resolve().parent / "content")
    parser.add_argument("--content-trust-keys", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    for path in (args.agent, args.ctl, args.etw_publish, args.etw_installer,
                 args.managed_installer, args.policy, args.content_default, args.content_managed):
        if not path.exists():
            raise SystemExit(f"required package input does not exist: {path}")
    if not args.agent.is_file() or not args.ctl.is_file() or not args.policy.is_file():
        raise SystemExit("agent, sysarmorctl, and policy inputs must be files")
    if not args.content_default.is_dir():
        raise SystemExit("content default input must be a directory")
    if not args.content_managed.is_dir():
        raise SystemExit("managed content source must be a directory")
    managed_content_files = sorted(args.content_managed.glob("*.json"))
    managed_content_refs = set()
    for path in managed_content_files:
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
            ref = document["metadata"]["id"]
            version = document["metadata"]["version"]
            kind = document["kind"]
        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            raise SystemExit(f"managed content has invalid metadata: {path.name}") from exc
        if not isinstance(ref, str) or not ref or not isinstance(version, str) or not version or not isinstance(kind, str) or not kind:
            raise SystemExit(f"managed content metadata is incomplete: {path.name}")
        if ref in managed_content_refs:
            raise SystemExit(f"managed content ref is duplicated: {ref}")
        managed_content_refs.add(ref)
    try:
        key_id, public_key_text = args.content_trust_keys.split("=", 1)
        public_key = base64.b64decode(public_key_text, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise SystemExit("content trust key must be <key-id>=<base64-ed25519-public-key>") from exc
    if not key_id or len(public_key) != 32:
        raise SystemExit("content trust key must contain a 32-byte Ed25519 public key")
    manifest_path = args.content_default / "content-manifest.json"
    if not manifest_path.is_file():
        raise SystemExit("content default directory must contain content-manifest.json")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        entries = manifest["entries"]
        listed = {entry["file"] for entry in entries}
    except (json.JSONDecodeError, KeyError, TypeError) as exc:
        raise SystemExit("content-manifest.json has an invalid shape") from exc
    if not isinstance(entries, list) or not entries:
        raise SystemExit("content manifest must contain at least one entry")
    if len(listed) != len(entries) or any(Path(name).name != name or not name.endswith(".json") for name in listed):
        raise SystemExit("content manifest filenames must be unique flat JSON filenames")
    actual = {path.name for path in args.content_default.glob("*.json") if path.name != "content-manifest.json"}
    if listed != actual:
        raise SystemExit("content manifest entries must exactly match the content JSON files")

    content_key_ids = set()
    for filename in sorted(listed):
        try:
            document = json.loads((args.content_default / filename).read_text(encoding="utf-8"))
            signed_key_id = document["integrity"]["key_id"]
        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            raise SystemExit(f"content file has no valid integrity key ID: {filename}") from exc
        if not isinstance(signed_key_id, str) or not signed_key_id:
            raise SystemExit(f"content file has no valid integrity key ID: {filename}")
        content_key_ids.add(signed_key_id)
    if content_key_ids != {key_id}:
        raise SystemExit(
            "content trust key ID must match the signing key ID in every packaged content file"
        )

    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        files = sorted(path for path in args.etw_publish.rglob("*") if path.is_file())
        if not files:
            raise SystemExit("ETW publish directory is empty")
        for path in files:
            archive.write(path, Path("bin") / path.relative_to(args.etw_publish))
    etw_bundle = inner.getvalue()
    etw_sha = hashlib.sha256(etw_bundle).hexdigest()

    installer = args.etw_installer.read_text(encoding="utf-8")
    if installer.count(PLACEHOLDER) != 1:
        raise SystemExit("ETW installer must contain exactly one archive SHA-256 placeholder")
    installer = installer.replace(PLACEHOLDER, etw_sha)
    managed_installer = args.managed_installer.read_text(encoding="utf-8")
    if managed_installer.count(CONTENT_TRUST_PLACEHOLDER) != 1:
        raise SystemExit("managed installer must contain exactly one content trust key placeholder")
    managed_installer = managed_installer.replace(CONTENT_TRUST_PLACEHOLDER, args.content_trust_keys)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(args.output, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        archive.write(args.agent, "agent/sysarmor-agent.exe")
        archive.write(args.ctl, "agent/sysarmorctl.exe")
        archive.write(args.policy, "policy.json")
        archive.writestr("etw/sysarmor-windows-etw.zip", etw_bundle)
        archive.writestr("etw/install-windows-etw.ps1", installer)
        archive.writestr("install-sysarmor-windows-managed.ps1", managed_installer)
        for path in sorted(args.content_default.glob("*.json")):
            archive.write(path, Path("content/default") / path.name)
        for path in managed_content_files:
            archive.write(path, Path("content/manager-source") / path.name)
    digest = hashlib.sha256(args.output.read_bytes()).hexdigest()
    print(f"archive={args.output}")
    print(f"sha256={digest}")
    print(f"bytes={args.output.stat().st_size}")


if __name__ == "__main__":
    main()
