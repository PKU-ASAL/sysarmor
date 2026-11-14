from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

from .schema import EFFECTIVE, ExperienceRecord, utc_now_iso


@dataclass(slots=True)
class ExperienceStoreData:
    records: list[ExperienceRecord]
    vectors: np.ndarray
    manifest: dict[str, Any]


class ExperienceStore:
    def __init__(self, root_dir: str | Path):
        self.root_dir = Path(root_dir)
        self.records_path = self.root_dir / "experiences.jsonl"
        self.vectors_path = self.root_dir / "vectors.npy"
        self.manifest_path = self.root_dir / "manifest.json"

    def write(
        self,
        *,
        records: list[ExperienceRecord],
        vectors: np.ndarray,
        embedding_backend: str,
        embedding_dim: int,
        embedding_model_path: str = "",
        build_stats: dict[str, Any] | None = None,
    ) -> None:
        self.root_dir.mkdir(parents=True, exist_ok=True)
        with self.records_path.open("w", encoding="utf-8") as handle:
            for record in records:
                handle.write(json.dumps(record.to_dict(), ensure_ascii=False) + "\n")
        np.save(self.vectors_path, np.asarray(vectors, dtype=np.float32))
        manifest = {
            "schema_version": "experience_store_v2",
            "built_at": utc_now_iso(),
            "records_path": self.records_path.name,
            "vectors_path": self.vectors_path.name,
            "embedding_backend": embedding_backend,
            "embedding_dim": int(embedding_dim),
            "embedding_model_path": str(embedding_model_path or ""),
            "record_count": len(records),
            "build_stats": dict(build_stats or {}),
        }
        self.manifest_path.write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def load(self) -> ExperienceStoreData:
        if not self.records_path.exists() or not self.vectors_path.exists() or not self.manifest_path.exists():
            raise FileNotFoundError(f"Missing experience store artifacts under {self.root_dir}")
        manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        records: list[ExperienceRecord] = []
        with self.records_path.open("r", encoding="utf-8") as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if not line:
                    continue
                payload = json.loads(line)
                # Transparent migration for stores produced before negative
                # experience support was added.
                payload.setdefault("effect_label", EFFECTIVE)
                payload.setdefault("execution_feedback_summary", "")
                payload.setdefault("risk_score", 0.0)
                records.append(ExperienceRecord(**payload))
        vectors = np.load(self.vectors_path)
        return ExperienceStoreData(records=records, vectors=vectors, manifest=manifest)
