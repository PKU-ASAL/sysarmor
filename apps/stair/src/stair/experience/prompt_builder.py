from __future__ import annotations

from .schema import RetrievedExperience, truncate_text


def _append_records(
    lines: list[str],
    retrieved: list[RetrievedExperience],
    *,
    warning: bool,
) -> None:
    for index, item in enumerate(retrieved, start=1):
        lines.append(f"{index}. Reference state:")
        lines.append(f"   {truncate_text(item.state_before_summary, 280)}")
        lines.append("   Risky action to avoid/adapt:" if warning else "   Referenced action:")
        lines.append(f"   {truncate_text(item.action_template, 220)}")
        lines.append("   Validated risk/effect:" if warning else "   Observed effect in that context:")
        lines.append(f"   {truncate_text(item.effect_summary, 220)}")
        if item.execution_feedback_summary:
            lines.append(f"   Feedback: {truncate_text(item.execution_feedback_summary, 220)}")
        metric = f"Risk score: {item.risk_score:.3f}" if warning else f"Progress score: {item.progress_score:.3f}"
        lines.append(f"   {metric} | Similarity to current state: {item.similarity_score:.3f}")


def build_experience_prompt(
    positive: list[RetrievedExperience],
    negative: list[RetrievedExperience] | None = None,
) -> str:
    negative = list(negative or [])
    if not positive and not negative:
        return "None."
    lines: list[str] = []
    if positive:
        lines.append("Positive experiences (validated in different labs; adapt to the current GAS):")
        _append_records(lines, positive, warning=False)
    if negative:
        if lines:
            lines.append("")
        lines.append("Negative experiences (HIGH_RISK outcomes; treat these as safety constraints):")
        _append_records(lines, negative, warning=True)
    return "\n".join(lines)
