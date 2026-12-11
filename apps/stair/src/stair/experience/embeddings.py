from __future__ import annotations

import os
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

import numpy as np


TOKEN_RE = re.compile(r"[A-Za-z0-9_./:-]+")
DEFAULT_MODEL_PATH = Path(__file__).resolve().parents[2] / "models" / "stella_en_1.5B_v5"


@dataclass(slots=True)
class HashingEmbedder:
    dim: int = 256
    backend_name: str = "hashing_v1"

    def encode(self, texts: Iterable[str]) -> np.ndarray:
        vectors = [self._encode_one(text) for text in texts]
        if not vectors:
            return np.zeros((0, self.dim), dtype=np.float32)
        return np.asarray(vectors, dtype=np.float32)

    def _encode_one(self, text: str) -> np.ndarray:
        vec = np.zeros(self.dim, dtype=np.float32)
        tokens = TOKEN_RE.findall(str(text or "").lower())
        if not tokens:
            return vec
        for token in tokens:
            slot = hash(token) % self.dim
            vec[slot] += 1.0
            bigram_slot = hash(f"bg:{token[:8]}") % self.dim
            vec[bigram_slot] += 0.35
        norm = float(np.linalg.norm(vec))
        if norm > 0:
            vec /= norm
        return vec


@dataclass(slots=True)
class StellaEmbedder:
    model_path: str
    device: str = "cuda"
    backend_name: str = "stella_en_1.5B_v5"
    dim: int = 1024
    batch_size: int = 8
    _model: object = field(init=False, repr=False)
    _tokenizer: object = field(init=False, repr=False)
    _torch: object = field(init=False, repr=False)
    _dense_weight: object = field(init=False, repr=False)
    _dense_bias: object = field(init=False, repr=False)
    _max_seq_length: int = field(init=False, repr=False, default=512)

    def __post_init__(self) -> None:
        import torch
        from safetensors.torch import load_file
        from transformers.models.auto.configuration_auto import AutoConfig
        from transformers.models.auto.modeling_auto import AutoModel
        from transformers.models.auto.tokenization_auto import AutoTokenizer

        self._torch = torch
        device = str(self.device or "cuda")
        raw_config = _read_model_config(self.model_path)
        config = AutoConfig.from_pretrained(
            self.model_path,
            trust_remote_code=True,
            local_files_only=True,
        )
        for key, value in _build_config_kwargs(self.model_path, raw_config=raw_config).items():
            setattr(config, key, value)

        self._tokenizer = AutoTokenizer.from_pretrained(
            self.model_path,
            trust_remote_code=True,
            local_files_only=True,
        )
        self._model = AutoModel.from_pretrained(
            self.model_path,
            config=config,
            trust_remote_code=True,
            local_files_only=True,
        )
        self._model.to(device)
        self._model.eval()

        sentence_cfg_path = Path(self.model_path) / "sentence_bert_config.json"
        if sentence_cfg_path.exists():
            try:
                sentence_cfg = json.loads(sentence_cfg_path.read_text(encoding="utf-8"))
                self._max_seq_length = int(sentence_cfg.get("max_seq_length") or 512)
            except Exception:
                self._max_seq_length = 512

        dense_path = Path(self.model_path) / "2_Dense_1024" / "model.safetensors"
        dense_state = load_file(str(dense_path), device="cpu")
        self._dense_weight = dense_state["linear.weight"].to(device)
        self._dense_bias = dense_state["linear.bias"].to(device)
        self.dim = int(self._dense_weight.shape[0])

    def encode(self, texts: Iterable[str]) -> np.ndarray:
        text_list = [str(text or "") for text in texts]
        if not text_list:
            return np.zeros((0, self.dim), dtype=np.float32)
        results: list[np.ndarray] = []
        torch = self._torch
        with torch.inference_mode():
            for start in range(0, len(text_list), self.batch_size):
                batch = text_list[start : start + self.batch_size]
                encoded = self._tokenizer(
                    batch,
                    padding=True,
                    truncation=True,
                    max_length=self._max_seq_length,
                    return_tensors="pt",
                )
                encoded = {key: value.to(self.device) for key, value in encoded.items()}
                outputs = self._model(**encoded, use_cache=False, return_dict=True)
                last_hidden_state = outputs.last_hidden_state
                attention_mask = encoded["attention_mask"]
                pooled = _mean_pool(last_hidden_state, attention_mask, torch)
                projected = torch.nn.functional.linear(pooled, self._dense_weight, self._dense_bias)
                normalized = torch.nn.functional.normalize(projected, p=2, dim=1)
                results.append(normalized.detach().cpu().numpy().astype(np.float32))
        return np.concatenate(results, axis=0)


def resolve_model_path(model_path: str | None = None) -> str:
    raw = str(model_path or os.getenv("EXPERIENCE_EMBED_MODEL_PATH") or "").strip()
    candidate = Path(raw) if raw else DEFAULT_MODEL_PATH
    return str(candidate)


def _read_model_config(model_path: str) -> dict[str, object]:
    config_path = Path(model_path) / "config.json"
    if not config_path.exists():
        return {}
    try:
        return json.loads(config_path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _build_config_kwargs(model_path: str, raw_config: dict[str, object] | None = None) -> dict[str, object]:
    payload = raw_config if raw_config is not None else _read_model_config(model_path)
    if not payload:
        return {}
    try:
        from transformers.models.qwen2.configuration_qwen2 import Qwen2Config

        base_config = Qwen2Config()
        known_keys = set(vars(base_config).keys()) | set(getattr(base_config, "__dict__", {}).keys())
    except Exception:
        known_keys = set()
    overrides: dict[str, object] = {}
    for key, value in payload.items():
        if key in known_keys:
            continue
        if isinstance(value, (str, int, float, bool, list, dict)) or value is None:
            overrides[key] = value
    # Current local environment drops rope_theta from Qwen2Config even though
    # stella's custom modeling code requires it.
    if "rope_theta" in payload:
        overrides["rope_theta"] = payload["rope_theta"]
    return overrides


def _mean_pool(last_hidden_state, attention_mask, torch):
    input_mask_expanded = attention_mask.unsqueeze(-1).expand(last_hidden_state.size()).float()
    sum_embeddings = torch.sum(last_hidden_state * input_mask_expanded, dim=1)
    sum_mask = torch.clamp(input_mask_expanded.sum(dim=1), min=1e-9)
    return sum_embeddings / sum_mask


def build_embedder(
    backend_name: str | None = None,
    dim: int = 256,
    model_path: str | None = None,
    allow_fallback: bool = True,
):
    requested = str(backend_name or os.getenv("EXPERIENCE_EMBED_BACKEND") or "auto").strip().lower()
    resolved_model_path = resolve_model_path(model_path)
    wants_stella = requested in {"auto", "stella", "stella_en_1.5b_v5", "sentence_transformer"}
    if wants_stella:
        try:
            import torch

            if not bool(torch.cuda.is_available()):
                raise RuntimeError("CUDA is not available")
            if not Path(resolved_model_path).exists():
                raise FileNotFoundError(f"Missing embedding model path: {resolved_model_path}")
            return StellaEmbedder(
                model_path=resolved_model_path,
                device="cuda",
            )
        except Exception:
            if not allow_fallback and requested != "auto":
                raise
    return HashingEmbedder(dim=dim)


def cosine_similarity(query: np.ndarray, matrix: np.ndarray) -> np.ndarray:
    if matrix.size == 0:
        return np.zeros((0,), dtype=np.float32)
    if query.ndim == 1:
        query = query.reshape(1, -1)
    query_norm = np.linalg.norm(query, axis=1, keepdims=True)
    query_norm[query_norm == 0] = 1.0
    matrix_norm = np.linalg.norm(matrix, axis=1, keepdims=True)
    matrix_norm[matrix_norm == 0] = 1.0
    normalized_query = query / query_norm
    normalized_matrix = matrix / matrix_norm
    scores = normalized_matrix @ normalized_query[0]
    return np.asarray(scores, dtype=np.float32)
