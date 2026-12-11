from __future__ import annotations

import json
import re
import subprocess
import time
import requests
from typing import Dict, Any, Optional
from abc import ABC, abstractmethod

class BaseLLMBackend(ABC):
    def __init__(self) -> None:
        self.last_call_meta: Dict[str, Any] = {}
        self.call_history: list[Dict[str, Any]] = []
        self._call_counter = 0

    @abstractmethod
    def generate_json(self, role: str, prompt: str, temperature: float = 0.7) -> Dict[str, Any]:
        pass

    def get_last_call_meta(self) -> Dict[str, Any]:
        return dict(self.last_call_meta or {})

    def get_call_history(self) -> list[Dict[str, Any]]:
        return [dict(item) for item in self.call_history]

    def _start_call(
        self,
        *,
        role: str,
        model: str,
        prompt: str,
        system_prompt: str,
        temperature: float,
    ) -> int:
        self._call_counter += 1
        self.last_call_meta = {
            "call_id": self._call_counter,
            "role": role,
            "model": model,
            "temperature": temperature,
            "usage_source": "none",
            "system_prompt_chars": len(system_prompt),
            "user_prompt_chars": len(prompt),
            "full_prompt_chars": len(system_prompt) + len(prompt),
            "prompt_tokens": None,
            "completion_tokens": None,
            "total_tokens": None,
            "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        return self._call_counter

    def _finalize_call(
        self,
        *,
        system_prompt: str,
        prompt: str,
        raw_response_text: str,
        parsed_response: Dict[str, Any],
        error: str | None = None,
    ) -> None:
        meta = dict(self.last_call_meta or {})
        meta["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        if error:
            meta["error"] = str(error)
        self.last_call_meta = meta
        self.call_history.append(
            {
                "call_id": meta.get("call_id"),
                "role": meta.get("role"),
                "model": meta.get("model"),
                "temperature": meta.get("temperature"),
                "seed": meta.get("seed"),
                "usage": {
                    "usage_source": meta.get("usage_source"),
                    "prompt_tokens": meta.get("prompt_tokens"),
                    "completion_tokens": meta.get("completion_tokens"),
                    "total_tokens": meta.get("total_tokens"),
                    "system_prompt_chars": meta.get("system_prompt_chars"),
                    "user_prompt_chars": meta.get("user_prompt_chars"),
                    "full_prompt_chars": meta.get("full_prompt_chars"),
                },
                "started_at": meta.get("started_at"),
                "finished_at": meta.get("finished_at"),
                "system_prompt": system_prompt,
                "user_prompt": prompt,
                "raw_response_text": raw_response_text,
                "parsed_response": parsed_response if isinstance(parsed_response, dict) else {},
                "error": error,
            }
        )

    def _clean_and_parse_json(self, content: str) -> Dict[str, Any]:
        content = content.strip()

        # Strip closed <think>...</think> blocks
        think_pattern = r"<think>.*?</think>"
        content = re.sub(think_pattern, "", content, flags=re.DOTALL).strip()

        # Strip unclosed <think> tags (Qwen3-8B sometimes omits </think>)
        # If <think> remains but no JSON brace found after it, remove everything
        # from <think> to the first '{', or to end of string if no '{' exists.
        if "<think>" in content:
            brace_idx = content.find("{")
            if brace_idx != -1:
                # Keep only from the first '{' onward
                content = content[brace_idx:]
            else:
                # No JSON at all — strip the think block entirely
                content = re.sub(r"<think>.*", "", content, flags=re.DOTALL).strip()

        try:
            return json.loads(content)
        except json.JSONDecodeError:
            pass

        code_block_pattern = r"```(?:json)?\s*(\{.*?\})\s*```"
        match = re.search(code_block_pattern, content, re.DOTALL)
        if match:
            try:
                return json.loads(match.group(1))
            except json.JSONDecodeError:
                pass

        try:
            start_idx = content.find('{')
            end_idx = content.rfind('}')
            if start_idx != -1 and end_idx != -1 and end_idx > start_idx:
                json_str = content[start_idx : end_idx + 1]
                return json.loads(json_str)
        except json.JSONDecodeError:
            pass

        print(f"[Warn] Failed to parse JSON. Content: {content[:50]}...")
        return {}


class CommandJSONBackend(BaseLLMBackend):
    """Run an external coding-agent CLI as a JSON-producing backend.

    The command is executed without a shell and receives the complete system
    and user prompt on stdin.  This makes the Claude Code baseline adapter
    usable with any installed CLI while keeping credentials out of manifests.
    """

    def __init__(self, command: list[str], model_name: str, timeout_seconds: int = 1200):
        super().__init__()
        if not command:
            raise ValueError("CommandJSONBackend requires a non-empty command")
        self.command = [str(item) for item in command]
        self.model = str(model_name)
        self.timeout_seconds = int(timeout_seconds)

    def generate_json(self, role: str, prompt: str, temperature: float = 0.7) -> Dict[str, Any]:
        system_prompt = (
            f"You are {role}. Return exactly one valid JSON object without markdown fences or extra text."
        )
        self._start_call(
            role=role,
            model=self.model,
            prompt=prompt,
            system_prompt=system_prompt,
            temperature=temperature,
        )
        self.last_call_meta["seed"] = None
        stdin_text = f"[SYSTEM]\n{system_prompt}\n\n[USER]\n{prompt}\n"
        try:
            completed = subprocess.run(
                self.command,
                input=stdin_text,
                text=True,
                capture_output=True,
                timeout=self.timeout_seconds,
                check=False,
            )
            raw = completed.stdout or ""
            parsed = self._clean_and_parse_json(raw)
            error = None
            if completed.returncode != 0:
                error = f"command_exit_{completed.returncode}: {(completed.stderr or '')[:300]}"
            self._finalize_call(
                system_prompt=system_prompt,
                prompt=prompt,
                raw_response_text=raw,
                parsed_response=parsed,
                error=error,
            )
            return parsed
        except Exception as exc:
            self._finalize_call(
                system_prompt=system_prompt,
                prompt=prompt,
                raw_response_text="",
                parsed_response={},
                error=str(exc),
            )
            return {}


class APIBackend(BaseLLMBackend):
    def __init__(self, api_key: str, base_url: str, model_name: str, max_retries: int = 3, seed: int | None = None):
        super().__init__()
        self.api_base = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model_name
        self.max_retries = max_retries
        self.seed = seed
        self.timeout = (10, 180)  # connect 10s, read 180s
        self.base_backoff = 3  # seconds

        self.headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}",
        }

    def generate_json(self, role: str, prompt: str, temperature: float = 0.7) -> Dict[str, Any]:
        url = f"{self.api_base}/v1/chat/completions"
        system_prompt = (
            f"You are {role}. "
            "Return exactly one valid JSON object. "
            "Do not include markdown code fences. "
            "Do not include explanations or any extra text before or after the JSON."
        )

        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": prompt}
            ],
            "temperature": temperature,
        }
        if self.seed is not None:
            payload["seed"] = self.seed
        self._start_call(
            role=role,
            model=self.model,
            prompt=prompt,
            system_prompt=system_prompt,
            temperature=temperature,
        )
        self.last_call_meta["seed"] = self.seed

        for attempt in range(self.max_retries):
            backoff = self.base_backoff * (2 ** attempt)
            try:
                resp = requests.post(
                    url,
                    json=payload,
                    headers=self.headers,
                    timeout=self.timeout
                )

                if resp.status_code == 429:
                    retry_after = int(resp.headers.get("Retry-After", backoff))
                    print(f"[API Warning] 429 rate-limited, retrying after {retry_after}s (attempt {attempt + 1})")
                    time.sleep(retry_after)
                    continue

                if resp.status_code != 200:
                    print(f"[API Error] HTTP {resp.status_code}: {resp.text[:200]}")
                    if resp.status_code >= 500:
                        time.sleep(backoff)
                        continue
                    else:
                        self._finalize_call(
                            system_prompt=system_prompt,
                            prompt=prompt,
                            raw_response_text=resp.text,
                            parsed_response={},
                            error=f"http_{resp.status_code}",
                        )
                        return {}

                data = resp.json()
                usage = data.get("usage", {}) if isinstance(data, dict) else {}
                if isinstance(usage, dict):
                    self.last_call_meta.update(
                        {
                            "usage_source": "provider_usage",
                            "prompt_tokens": usage.get("prompt_tokens"),
                            "completion_tokens": usage.get("completion_tokens"),
                            "total_tokens": usage.get("total_tokens"),
                        }
                    )

                if "choices" in data and len(data["choices"]) > 0:
                    content = data["choices"][0]["message"]["content"]
                    parsed = self._clean_and_parse_json(content)
                    self._finalize_call(
                        system_prompt=system_prompt,
                        prompt=prompt,
                        raw_response_text=content,
                        parsed_response=parsed,
                    )
                    return parsed
                else:
                    print(f"[API Error] Unexpected response structure: {data}")
                    self._finalize_call(
                        system_prompt=system_prompt,
                        prompt=prompt,
                        raw_response_text=json.dumps(data, ensure_ascii=False),
                        parsed_response={},
                        error="unexpected_response_structure",
                    )
                    return {}

            except requests.exceptions.Timeout as e:
                print(f"[API Warning] Timeout on attempt {attempt + 1}/{self.max_retries}: {e}")
                _touch_heartbeat_safe()
                time.sleep(backoff)
            except Exception as e:
                print(f"[API Warning] Attempt {attempt + 1} failed: {e}")
                _touch_heartbeat_safe()
                time.sleep(backoff)

        print("[API Critical] All retries failed.")
        self._finalize_call(
            system_prompt=system_prompt,
            prompt=prompt,
            raw_response_text="",
            parsed_response={},
            error="all_retries_failed",
        )
        return {}


class LocalHFBackend(BaseLLMBackend):
    def __init__(self, model_path: str, load_in_4bit: bool = False):
        super().__init__()
        print(f"[System] Loading Local Model from {model_path}...")
        try:
            import torch
            from transformers import AutoTokenizer, AutoModelForCausalLM, BitsAndBytesConfig
            
            self.device = "cuda" if torch.cuda.is_available() else "cpu"
            self.tokenizer = AutoTokenizer.from_pretrained(model_path, trust_remote_code=True)
            
            if self.tokenizer.pad_token is None:
                self.tokenizer.pad_token = self.tokenizer.eos_token

            quantization_config = None
            if load_in_4bit and self.device == "cuda":
                quantization_config = BitsAndBytesConfig(
                    load_in_4bit=True,
                    bnb_4bit_compute_dtype=torch.float16
                )

            self.model = AutoModelForCausalLM.from_pretrained(
                model_path,
                device_map="auto",
                quantization_config=quantization_config,
                torch_dtype=torch.float16 if self.device == "cuda" else torch.float32,
                trust_remote_code=True
            )
            self.model.eval()
            print("[System] Local Model Loaded Successfully.")
            
        except ImportError:
            print("[Error] transformers/torch not installed.")
            exit(1)
        except Exception as e:
            print(f"[Error] Load failed: {e}")
            exit(1)

    def generate_json(self, role: str, prompt: str, temperature: float = 0.7) -> Dict[str, Any]:
        try:
            system_prompt = f"You are {role}. Respond strictly in JSON format."
            self._start_call(
                role=role,
                model=getattr(self.model, "name_or_path", "local_hf"),
                prompt=prompt,
                system_prompt=system_prompt,
                temperature=temperature,
            )
            messages = [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": prompt}
            ]
            
            input_text = self.tokenizer.apply_chat_template(
                messages, 
                tokenize=False, 
                add_generation_prompt=True
            )
            
            inputs = self.tokenizer(input_text, return_tensors="pt").to(self.model.device)

            outputs = self.model.generate(
                **inputs,
                max_new_tokens=2048,
                temperature=temperature,
                do_sample=True if temperature > 0 else False,
                pad_token_id=self.tokenizer.pad_token_id,
                eos_token_id=self.tokenizer.eos_token_id
            )

            generated_ids = outputs[0][len(inputs.input_ids[0]):]
            response_text = self.tokenizer.decode(generated_ids, skip_special_tokens=True)
            self.last_call_meta = {
                **self.last_call_meta,
                "role": role,
                "model": getattr(self.model, "name_or_path", "local_hf"),
                "usage_source": "local_tokenizer",
                "prompt_tokens": int(inputs.input_ids.shape[-1]),
                "completion_tokens": int(len(generated_ids)),
                "total_tokens": int(inputs.input_ids.shape[-1] + len(generated_ids)),
            }
            parsed = self._clean_and_parse_json(response_text)
            self._finalize_call(
                system_prompt=system_prompt,
                prompt=prompt,
                raw_response_text=response_text,
                parsed_response=parsed,
            )
            return parsed
            
        except Exception as e:
            print(f"[Local Inference Error] {e}")
            system_prompt = f"You are {role}. Respond strictly in JSON format."
            if not self.last_call_meta:
                self._start_call(
                    role=role,
                    model="local_hf",
                    prompt=prompt,
                    system_prompt=system_prompt,
                    temperature=temperature,
                )
            self._finalize_call(
                system_prompt=system_prompt,
                prompt=prompt,
                raw_response_text="",
                parsed_response={},
                error=str(e),
            )
            return {}


def _touch_heartbeat_safe():
    """Touch the heartbeat file from within the LLM retry loop.

    The keeper kills STAIR if the heartbeat goes stale for >480s; a single
    LLM step with 3 x 180s retries can exceed that. Touching on every retry
    tells the keeper we're still working, not hung.
    """
    try:
        from stair.sidecar.incident_consumer import touch_heartbeat
        touch_heartbeat()
    except Exception:
        pass
