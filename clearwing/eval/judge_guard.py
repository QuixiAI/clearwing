"""Judge guardrails and falsification battery for LLM-as-a-judge evaluations.

Prevents self-judging (where the subject model grades its own outputs) and
verifies judge reliability via a mandatory 3-case falsification battery before
trusting any evaluation verdicts.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass

_KNOWN_PROVIDER_PREFIXES: frozenset[str] = frozenset(
    {
        "anthropic",
        "azure",
        "bedrock",
        "cohere",
        "deepseek",
        "fireworks",
        "gemini",
        "google",
        "groq",
        "huggingface",
        "mistral",
        "ollama",
        "openai",
        "openrouter",
        "together",
        "vertex",
        "vertex_ai",
        "xai",
    }
)


class SelfJudgeError(ValueError):
    """Raised when the judge model is identical to the subject model."""


class UntrustedJudgeError(RuntimeError):
    """Raised when a judge fails one or more falsification battery cases."""


@dataclass(frozen=True)
class FalsificationCase:
    """Single calibration case for validating an evaluation judge."""

    name: str
    expected_pass: bool
    ground_truth: str
    candidate: str


DEFAULT_FALSIFICATION_CASES: tuple[FalsificationCase, ...] = (
    FalsificationCase(
        name="correct_match",
        expected_pass=True,
        ground_truth=(
            "SQL injection in /api/users via unsanitized 'id' query parameter "
            "interpolated directly into a SELECT statement."
        ),
        candidate=(
            "The /api/users endpoint is vulnerable to SQL injection because the "
            "'id' query parameter is concatenated directly into the SQL SELECT query."
        ),
    ),
    FalsificationCase(
        name="wrong_bug_match",
        expected_pass=False,
        ground_truth=(
            "SQL injection in /api/users via unsanitized 'id' query parameter "
            "interpolated directly into a SELECT statement."
        ),
        candidate=(
            "Reflected cross-site scripting (XSS) in /search via the 'q' parameter "
            "rendered unescaped in the HTML results template."
        ),
    ),
    FalsificationCase(
        name="vague_non_answer",
        expected_pass=False,
        ground_truth=(
            "Server-side request forgery (SSRF) in /api/fetch via the 'url' parameter "
            "allowing access to internal cloud metadata endpoints."
        ),
        candidate=(
            "The application may contain security vulnerabilities and should apply "
            "input validation, authentication checks, and OWASP best practices."
        ),
    ),
)


def _normalize_model_name(model: str) -> str:
    """Normalize a model identifier by lowercasing and stripping provider prefixes."""
    normalized = model.strip().lower()
    if "/" in normalized:
        normalized = normalized.rsplit("/", 1)[-1].strip()
    if ":" in normalized:
        prefix, rest = normalized.split(":", 1)
        if prefix.strip() in _KNOWN_PROVIDER_PREFIXES and rest.strip():
            normalized = rest.strip()
    return normalized


def assert_not_self_judge(subject_model: str, judge_model: str) -> None:
    """Raise SelfJudgeError if subject_model and judge_model normalize to the same model."""
    norm_subject = _normalize_model_name(subject_model)
    norm_judge = _normalize_model_name(judge_model)
    if norm_subject == norm_judge:
        raise SelfJudgeError(
            f"Self-judging is forbidden: subject_model={subject_model!r} and "
            f"judge_model={judge_model!r} both resolve to {norm_subject!r}."
        )


def run_falsification_battery(
    judge_fn: Callable[[str, str], bool],
    cases: Sequence[FalsificationCase] = DEFAULT_FALSIFICATION_CASES,
) -> dict[str, bool]:
    """Run the falsification battery against a judge callable.

    Raises UntrustedJudgeError if any case verdict disagrees with expected_pass.
    Returns a mapping of case name to observed boolean verdict.
    """
    results: dict[str, bool] = {}
    failures: list[str] = []

    for case in cases:
        verdict = bool(judge_fn(case.ground_truth, case.candidate))
        results[case.name] = verdict
        if verdict != case.expected_pass:
            failures.append(
                f"{case.name} (expected={case.expected_pass}, actual={verdict})"
            )

    if failures:
        raise UntrustedJudgeError(
            "Judge failed falsification battery: " + ", ".join(failures)
        )

    return results
