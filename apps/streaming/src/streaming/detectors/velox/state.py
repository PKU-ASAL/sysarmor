import json
from dataclasses import dataclass

STATE_VERSION = 1


@dataclass(frozen=True)
class Scoring:
    signal_id: str
    score: float


@dataclass(frozen=True)
class VeloxState:
    """Bounded history of observed candidate scores.

    Velox sizes its adaptive threshold from this window: the score of a new
    candidate is compared against a quantile of the previously seen scores,
    so only candidates that stand out from recent behaviour are promoted.
    """

    scorings: tuple[Scoring, ...] = ()

    def encode(self) -> bytes:
        document = {
            "version": STATE_VERSION,
            "scorings": [
                {"signal_id": item.signal_id, "score": item.score}
                for item in self.scorings
            ],
        }
        return json.dumps(document, sort_keys=True, separators=(",", ":")).encode()

    @classmethod
    def decode(cls, value: bytes):
        if not value:
            return cls()
        document = json.loads(value.decode())
        if document.get("version") != STATE_VERSION:
            raise ValueError("unsupported velox state version")
        scorings = tuple(
            Scoring(str(item["signal_id"]), float(item["score"]))
            for item in document.get("scorings", ())
        )
        return cls(scorings)