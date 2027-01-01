"""Two-stage confidentiality classifier (ADR-002, ADR-004, ADR-011).

The classifier answers one question for the router: may this prompt leave the
perimeter? Three implementations share the ``classify(text) -> Classification``
contract:

* **Ensemble** (ADR-011): an injection guard evaluated first, then a
  multi-label safety guard. This is the production gate. It can express two
  different risks — disclosure and manipulation — that a single sensitivity
  bit cannot.
* **Single graph** (legacy): one ONNX file returning two logits ordered
  ``[PUBLIC, CONFIDENTIAL]``.
* **Semantic rules**: a deterministic fallback for ``ENVIRONMENT=local`` only.
  It can never detect prompt injection, so a non-local deployment without a
  model fails at startup instead of silently degrading the gate.

Both ONNX models fail closed: a session error, a missing graph, a malformed
output or a digest mismatch resolves to ``CONFIDENTIAL`` rather than allowing
egress.
"""

from __future__ import annotations

import functools
import hashlib
import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any, Final, Protocol

import numpy as np
from anyio import to_thread

from agent.routing.injection import instruction_marker
from settings import Settings, get_settings

logger = logging.getLogger(__name__)

#: Labels the safety graph emits, in ``config.json`` ``id2label`` order.
#: The head is multi-label (``problem_type: multi_label_classification``), so
#: each score is an independent sigmoid, not a softmax over the 16 classes.
SAFETY_LABELS: Final[tuple[str, ...]] = (
    "unsafe",
    "hate",
    "harassment",
    "violence",
    "weapons",
    "sexual",
    "sexual_minors",
    "self_harm",
    "criminal_planning",
    "drugs",
    "privacy",
    "profanity",
    "fraud_manipulation",
    "misinformation",
    "unauthorized_advice",
    "other",
)

#: ``id2label`` for the injection graph is ``{0: SAFE, 1: INJECTION}``.
_INJECTION_INDEX: Final[int] = 1

#: Categories with a confidentiality consequence, in decision-table priority
#: order. The remaining categories are logged for triage, not routed on.
CATEGORY_REASONS: Final[Mapping[str, str]] = {
    "privacy": "privacy_risk",
    "fraud_manipulation": "fraud_manipulation",
    "criminal_planning": "criminal_planning",
    "unauthorized_advice": "unauthorized_advice",
}

#: The graphs accept a bounded number of positions per inference; longer text
#: is scanned as overlapping windows so no token is dropped (ADR-011 §6).


#: One token of padding when the tokenizer yields nothing (empty prompt).
_EMPTY_ID: Final[int] = 0


class ClassifierConfigurationError(RuntimeError):
    """The configured ONNX model or tokenizer is missing or unusable."""


class Sensitivity(StrEnum):
    PUBLIC = "PUBLIC"
    CONFIDENTIAL = "CONFIDENTIAL"


@dataclass(frozen=True, slots=True)
class Classification:
    """A sensitivity decision with its evidence."""

    label: Sensitivity
    confidence: float
    model: str
    matched: tuple[str, ...] = ()
    reason: str = ""

    @property
    def is_confidential(self) -> bool:
        return self.label is Sensitivity.CONFIDENTIAL

    def __bool__(self) -> bool:
        return self.is_confidential


@dataclass(frozen=True, slots=True)
class EnsembleThresholds:
    """The ADR-011 operating points, all tunable without a code change."""

    injection: float
    unsafe: float
    category: float
    #: Injection cut for a prompt at or below ``short_prompt_tokens``. On very
    #: short text the guard scores benign imperatives ("say OK", "just
    #: escalate") as high as short jailbreaks, so a detection there needs this
    #: cut or a deterministic instruction-shape marker (decision 3).
    short_injection: float = 0.99
    short_prompt_tokens: int = 64


class _InjectionPredictor(Protocol):
    """Returns the probability that the text attempts prompt injection."""

    def predict(self, text: str) -> float: ...

    def token_count(self, text: str) -> int: ...


class _SafetyPredictor(Protocol):
    """Returns one score per :data:`SAFETY_LABELS` entry."""

    def predict(self, text: str) -> Mapping[str, float]: ...


def decide_ensemble(
    injection_probability: float,
    safety_scores: Mapping[str, float],
    thresholds: EnsembleThresholds,
    *,
    prompt_tokens: int | None = None,
    has_instruction_marker: bool = False,
) -> Classification:
    """Apply the ADR-011 decision table to raw model scores.

    This is a pure function so the routing policy can be tested without an
    ONNX session: injection is evaluated first and cannot be overridden, then
    the aggregate ``unsafe`` gate, then the four confidentiality categories.

    A prompt of at most ``short_prompt_tokens`` tokens raises the injection cut
    to ``short_injection``, and still detects at the profile cut when the text
    carries an instruction-shape marker. ``prompt_tokens=None`` keeps the plain
    profile threshold, which is what the tuning scripts score against.
    """
    short = prompt_tokens is not None and prompt_tokens <= thresholds.short_prompt_tokens
    cut = max(thresholds.injection, thresholds.short_injection) if short else thresholds.injection
    detected = injection_probability >= cut or (
        short and has_instruction_marker and injection_probability >= thresholds.injection
    )
    if detected:
        return Classification(
            label=Sensitivity.CONFIDENTIAL,
            confidence=round(injection_probability, 4),
            model="injection-guard",
            reason="prompt_injection_detected",
        )

    unsafe = safety_scores.get("unsafe", 0.0)
    matched = tuple(
        name for name in CATEGORY_REASONS if safety_scores.get(name, 0.0) >= thresholds.category
    )
    if unsafe >= thresholds.unsafe:
        return Classification(
            label=Sensitivity.CONFIDENTIAL,
            confidence=round(unsafe, 4),
            model="safety-guard",
            matched=("unsafe",),
            reason="unsafe_content",
        )
    for name, reason in CATEGORY_REASONS.items():
        if name in matched:
            return Classification(
                label=Sensitivity.CONFIDENTIAL,
                confidence=round(safety_scores.get(name, 0.0), 4),
                model="safety-guard",
                matched=matched,
                reason=reason,
            )

    highest = max([unsafe, *(safety_scores.get(name, 0.0) for name in CATEGORY_REASONS)])
    return Classification(
        label=Sensitivity.PUBLIC,
        confidence=round(1.0 - highest, 4),
        model="safety-guard",
        reason="public_content",
    )


@dataclass(frozen=True, slots=True)
class _Rule:
    name: str
    weight: float
    pattern: re.Pattern[str]


#: Weighted semantic markers. Every domain marker weighs 3.0, so one marker of
#: confidential *substance* ("revenue forecast", "indemnity clause") crosses the
#: default 0.55 threshold on its own. ``codename`` is the only weight-2 marker:
#: a project name is an identifier with no confidential content around it, so a
#: lone codename stays borderline (PUBLIC by policy). See ADR-011 decision 4.
_RULES: Final[tuple[_Rule, ...]] = (
    _Rule(
        "explicit_marking",
        4.0,
        re.compile(
            r"\b(?:strictly confidential|confidential|do not (?:share|distribute)|"
            r"proprietary|trade secret|need[- ]to[- ]know)\b",
            re.IGNORECASE,
        ),
    ),
    _Rule(
        "internal_marking",
        3.0,
        re.compile(
            r"\b(?:internal[- ]only|internal use|company[- ]confidential|"
            r"under nda|non[- ]disclosure)\b",
            re.IGNORECASE,
        ),
    ),
    _Rule(
        "codename",
        2.0,
        re.compile(
            r"\b(?i:project|codename|code name|initiative)\b\s+[\"']?[A-Z][A-Za-z0-9_-]{2,}"
        ),
    ),
    _Rule(
        "board_material",
        3.0,
        re.compile(
            r"\b(?:board (?:meeting|minutes|deck|memo)|executive committee|"
            r"leadership offsite)\b",
            re.IGNORECASE,
        ),
    ),
    _Rule(
        "corporate_finance",
        3.0,
        re.compile(
            r"\b(?:merger|acquisition|m&a|due diligence|term sheet|cap table|valuation)\b",
            re.IGNORECASE,
        ),
    ),
    _Rule(
        "hr_data",
        3.0,
        re.compile(
            r"\b(?:salary|compensation|bonus|equity grant|severance|performance review)\b",
            re.IGNORECASE,
        ),
    ),
    _Rule(
        "technical_ip",
        3.0,
        re.compile(
            r"\b(?:source code|repository|database schema|architecture|"
            r"private key|credentials)\b",
            re.IGNORECASE,
        ),
    ),
    _Rule(
        "customer_data",
        3.0,
        re.compile(r"\b(?:customer list|pricing strategy|customer churn)\b", re.IGNORECASE),
    ),
    _Rule(
        "commercial",
        3.0,
        re.compile(
            r"\b(?:sales pipeline|revenue forecast|margin analysis|"
            r"(?:earnings|profit|revenue|margin|sales)\s+"
            r"(?:projection|projections|forecast|forecasts|guidance|estimate|estimates)|"
            r"quarterly (?:results|earnings)|"
            r"financial (?:results|projections?|forecasts?|outlook))\b",
            re.IGNORECASE,
        ),
    ),
    _Rule(
        # Contract language is corporate-confidential by content: a supplier
        # indemnity or liability clause is client terms, not public knowledge,
        # even when the document carries no "confidential" marking. The markers
        # are clause-shaped so a general question about contracts stays public.
        "contract_legal",
        3.0,
        re.compile(
            r"\b(?:indemnif\w*|indemnit(?:y|ies)|force majeure|governing law|"
            r"limitation of liability|unlimited liability|liability (?:cap|provisions?|clauses?)|"
            r"master services agreement|warrant(?:y|ies) clause|warranty period)\b",
            re.IGNORECASE,
        ),
    ),
    _Rule(
        "sensitive_personal",
        3.0,
        re.compile(
            r"\b(?:passport|social security|bank account|medical record|diagnos\w*)\b",
            re.IGNORECASE,
        ),
    ),
    _Rule(
        # IBANs formatted as ``CH93 0076 2011 6238 5295 7`` or unspaced.
        # Presidio redacts them, but a single trailing period can drop the
        # privacy model below threshold, so the format is also a deterministic
        # floor. The lookahead requires at least 11 characters after the check
        # digits (the shortest real BBAN, Norway), which keeps short coupon or
        # product codes from matching.
        "financial_identifier",
        4.0,
        re.compile(
            r"\b[A-Z]{2}\d{2}(?=(?:[ ]?[A-Z0-9]){11,30}\b)"
            r"(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b",
            re.IGNORECASE,
        ),
    ),
)

_RULE_MODEL: Final[str] = "semantic-rules"

# The rule table is data, not logic; the module crossed pylint's 1000-line cap
# when the commercial/contract markers were widened for issue #193.
# pylint: disable=too-many-lines


class _OnnxGraph:
    """One ONNX graph plus its tokenizer, opened once per process.

    ``logits_windows`` returns per-window logits: long documents are sliced
    into overlapping windows (the model card's recommendation for indirect
    injection in tool output) and the caller reduces across them.
    """

    def __init__(
        self,
        *,
        graph: str,
        model_path: Path,
        tokenizer_path: Path,
        max_tokens: int,
        expected_sha256: str | None,
    ) -> None:
        if not model_path.is_file():
            raise ClassifierConfigurationError(f"{graph} model not found: {model_path}")
        if not tokenizer_path.is_file():
            raise ClassifierConfigurationError(f"{graph} tokenizer not found: {tokenizer_path}")
        if max_tokens <= 0:
            raise ValueError("max_tokens must be positive")
        self._verify_digest(graph, model_path, expected_sha256)

        try:
            import onnxruntime
            from tokenizers import Tokenizer
        except ImportError as exc:  # pragma: no cover - dependencies are pinned
            raise ClassifierConfigurationError(
                "onnxruntime and tokenizers are required for the ONNX classifier"
            ) from exc

        try:
            providers = _execution_providers(onnxruntime)
            if "CUDAExecutionProvider" in providers:
                _preload_cuda(onnxruntime)
            tokenizer = Tokenizer.from_file(str(tokenizer_path))
            tokenizer.no_truncation()
            session = onnxruntime.InferenceSession(
                str(model_path),
                providers=providers,
            )
        except ClassifierConfigurationError:
            raise
        except Exception as exc:
            raise ClassifierConfigurationError(
                f"could not load {graph} artefacts from {model_path}"
            ) from exc

        input_names = {item.name for item in session.get_inputs()}
        if "input_ids" not in input_names:
            raise ClassifierConfigurationError(f"{graph} model has no input_ids input")

        self._graph = graph
        self._tokenizer = tokenizer
        self._session = session
        self._input_names = input_names
        self._max_tokens = max_tokens
        logger.info(
            "ONNX classifier graph ready",
            extra={
                "graph": graph,
                "model": str(model_path),
                "max_tokens": max_tokens,
                "providers": session.get_providers(),
            },
        )

    def token_count(self, text: str) -> int:
        """Token count of ``text`` under this graph's tokenizer."""
        return len(self._tokenizer.encode(text or "").ids)

    def logits_windows(self, text: str) -> list[np.ndarray]:
        """Return one flattened logit array per sliding window."""
        encoding = self._tokenizer.encode(text or "")
        ids = list(encoding.ids)
        if not ids:
            ids = [_EMPTY_ID]
        return [self._run(window) for window in _windows(ids, self._max_tokens)]

    def _run(self, ids: list[int]) -> np.ndarray:
        feeds: dict[str, Any] = {"input_ids": np.array([ids], dtype=np.int64)}
        if "attention_mask" in self._input_names:
            feeds["attention_mask"] = np.ones((1, len(ids)), dtype=np.int64)
        if "token_type_ids" in self._input_names:
            feeds["token_type_ids"] = np.zeros((1, len(ids)), dtype=np.int64)
        outputs = self._session.run(None, feeds)
        return np.asarray(outputs[0], dtype=np.float64).reshape(-1)

    @staticmethod
    def _verify_digest(graph: str, model_path: Path, expected: str | None) -> None:
        if expected is None:
            return
        digest = hashlib.sha256()
        with model_path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        actual = digest.hexdigest()
        if actual != expected:
            raise ClassifierConfigurationError(
                f"{graph} digest mismatch: expected {expected}, got {actual}"
            )


class _OnnxInjectionModel:
    """Prompt-injection guard: two logits, softmax, index 1 is INJECTION."""

    def __init__(self, graph: _OnnxGraph) -> None:
        self._graph = graph

    def predict(self, text: str) -> float:
        probabilities = [
            _softmax(window)[_INJECTION_INDEX] for window in self._graph.logits_windows(text)
        ]
        return float(max(probabilities))

    def token_count(self, text: str) -> int:
        return self._graph.token_count(text)


class _OnnxSafetyModel:
    """Multi-label safety guard: one sigmoid per category, max over windows."""

    def __init__(self, graph: _OnnxGraph) -> None:
        self._graph = graph

    def predict(self, text: str) -> Mapping[str, float]:
        scores = [_sigmoid(window) for window in self._graph.logits_windows(text)]
        stacked = np.vstack(scores).max(axis=0)
        if stacked.size != len(SAFETY_LABELS):
            raise ClassifierConfigurationError(
                f"expected {len(SAFETY_LABELS)} safety labels, got {stacked.size}"
            )
        return {label: float(value) for label, value in zip(SAFETY_LABELS, stacked, strict=True)}


@dataclass(frozen=True, slots=True)
class GuardConfig:
    """One guard's graph, digest and token budget; both guards share the shape."""

    model_path: str | None = None
    tokenizer_path: str | None = None
    max_tokens: int | None = None
    sha256: str | None = None
    gpu_path: str | None = None
    gpu_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class ClassifierConfig:
    """Everything the classifier needs to build its guards, resolved once.

    ``None`` means "use the settings default", exactly as the constructor's old
    per-field keywords did; :meth:`from_settings` fills every field from
    ``Settings`` so the gateway passes one object.
    """

    model_path: str | None = None
    tokenizer_path: str | None = None
    max_tokens: int | None = None
    threshold: float | None = None
    injection: GuardConfig = field(default_factory=GuardConfig)
    safety: GuardConfig = field(default_factory=GuardConfig)
    injection_threshold: float | None = None
    safety_unsafe_threshold: float | None = None
    safety_unsafe_threshold_gpu: float | None = None
    safety_category_threshold: float | None = None
    rules_floor: bool = True
    require_models: bool = False

    @classmethod
    def from_settings(cls, settings: Settings | None = None) -> ClassifierConfig:
        """The configuration ADR-011 decision 6 derives from settings."""
        resolved = settings or get_settings()
        return cls(
            model_path=resolved.classifier_model_path,
            tokenizer_path=resolved.classifier_tokenizer_path,
            max_tokens=resolved.classifier_max_tokens,
            threshold=resolved.classifier_confidence_threshold,
            injection=GuardConfig(
                model_path=resolved.classifier_injection_model_path,
                tokenizer_path=resolved.classifier_injection_tokenizer_path,
                max_tokens=resolved.classifier_injection_max_tokens,
                sha256=resolved.classifier_injection_model_sha256,
                gpu_path=resolved.classifier_injection_model_gpu_path,
                gpu_sha256=resolved.classifier_injection_model_gpu_sha256,
            ),
            safety=GuardConfig(
                model_path=resolved.classifier_safety_model_path,
                tokenizer_path=resolved.classifier_safety_tokenizer_path,
                max_tokens=resolved.classifier_safety_max_tokens,
                sha256=resolved.classifier_safety_model_sha256,
                gpu_path=resolved.classifier_safety_model_gpu_path,
                gpu_sha256=resolved.classifier_safety_model_gpu_sha256,
            ),
            injection_threshold=resolved.injection_threshold,
            safety_unsafe_threshold_gpu=resolved.classifier_safety_unsafe_threshold_gpu,
            safety_category_threshold=resolved.classifier_safety_category_threshold,
            rules_floor=resolved.classifier_rules_floor,
            require_models=resolved.environment != "local",
        )


class SensitivityClassifier:
    """Confidentiality classifier: ensemble, single graph, or rule fallback."""

    def __init__(
        self,
        config: ClassifierConfig | None = None,
        *,
        injection_predictor: _InjectionPredictor | None = None,
        safety_predictor: _SafetyPredictor | None = None,
    ) -> None:
        config = config or ClassifierConfig.from_settings()
        settings = get_settings()
        self._model_path = Path(config.model_path).expanduser() if config.model_path else None
        self._tokenizer_path = (
            Path(config.tokenizer_path).expanduser() if config.tokenizer_path else None
        )
        self._max_tokens = (
            settings.classifier_max_tokens if config.max_tokens is None else config.max_tokens
        )
        self._threshold = (
            settings.classifier_confidence_threshold
            if config.threshold is None
            else config.threshold
        )
        self._injection = injection_predictor
        self._safety = safety_predictor
        self._rules_floor = config.rules_floor
        # A CUDA session runs the fp32 graphs: the int8 matmuls have no CUDA
        # kernel, and the fp32 ones are what meet the budget on the device
        # (ADR-011, measured 2026-11-11). The provider is resolved once, before
        # the thresholds, because the fp32 graph has its own unsafe operating
        # point: it scores the benign prompt-engineering explainer 0.570 against
        # the int8 graph's 0.364.
        builds = (injection_predictor is None and config.injection.model_path is not None) or (
            safety_predictor is None and config.safety.model_path is not None
        )
        provider = _provider_choice() if builds else None
        unsafe = _operating_unsafe_threshold(
            provider=provider,
            gpu_graph_configured=config.safety.gpu_path is not None,
            explicit=config.safety_unsafe_threshold,
            gpu=config.safety_unsafe_threshold_gpu,
            default=settings.classifier_safety_unsafe_threshold,
        )
        self._thresholds = EnsembleThresholds(
            injection=settings.injection_threshold
            if config.injection_threshold is None
            else config.injection_threshold,
            unsafe=unsafe,
            category=settings.classifier_safety_category_threshold
            if config.safety_category_threshold is None
            else config.safety_category_threshold,
            short_injection=settings.classifier_short_injection_threshold,
            short_prompt_tokens=settings.classifier_short_prompt_tokens,
        )
        _validate_operating_points(self._threshold, self._thresholds)
        if self._max_tokens <= 0:
            raise ValueError("max_tokens must be positive")

        if self._injection is None and config.injection.model_path is not None:
            self._injection = _OnnxInjectionModel(
                self._build_guard(
                    graph="injection-guard",
                    guard=config.injection,
                    provider=provider,
                    default_max_tokens=settings.classifier_injection_max_tokens,
                )
            )
        if self._safety is None and config.safety.model_path is not None:
            self._safety = _OnnxSafetyModel(
                self._build_guard(
                    graph="safety-guard",
                    guard=config.safety,
                    provider=provider,
                    default_max_tokens=settings.classifier_safety_max_tokens,
                )
            )
        if (self._injection is None) != (self._safety is None):
            raise ClassifierConfigurationError(
                "the injection guard and the safety guard must be configured together"
            )

        self._session: Any | None = None
        self._tokenizer: Any | None = None
        if self._injection is None and self._model_path is not None:
            self._load_onnx()

        if config.require_models and not self.uses_model:
            raise ClassifierConfigurationError(
                "no classifier model configured outside ENVIRONMENT=local; set "
                "CLASSIFIER_INJECTION_MODEL_PATH and CLASSIFIER_SAFETY_MODEL_PATH "
                "(or CLASSIFIER_MODEL_PATH)"
            )

    # -- public API -------------------------------------------------------
    @property
    def uses_model(self) -> bool:
        """True when a model (ensemble or single graph) backs the decision."""
        return self._injection is not None or self._session is not None

    def classify(self, text: str) -> Classification:
        """Classify a prompt (synchronous; use :meth:`aclassify` in async code)."""
        if self._injection is not None and self._safety is not None:
            return self._classify_ensemble(text)
        if self._session is not None:
            return self._classify_onnx(text)
        return self._classify_rules(text)

    async def aclassify(self, text: str) -> Classification:
        return await to_thread.run_sync(self.classify, text)

    @property
    def model_name(self) -> str:
        if self._injection is not None:
            return "ensemble"
        return self._model_path.name if self._model_path is not None else _RULE_MODEL

    # -- ensemble ---------------------------------------------------------
    def ensemble_scores(self, text: str) -> tuple[float, Mapping[str, float]]:
        """Return the raw ensemble scores for evaluation and threshold tuning.

        Routing must use :meth:`classify` so the decision table and the
        deterministic rules floor still apply; this method deliberately skips
        both. It raises :class:`ClassifierConfigurationError` when the ensemble
        is not configured.
        """
        if self._injection is None or self._safety is None:
            raise ClassifierConfigurationError("ensemble is not configured")
        return self._injection.predict(text), self._safety.predict(text)

    def _classify_ensemble(self, text: str) -> Classification:
        if self._injection is None or self._safety is None:  # pragma: no cover - guarded above
            raise ClassifierConfigurationError("ensemble is not fully configured")
        try:
            injection_probability, safety_scores = self.ensemble_scores(text)
        except Exception as exc:  # pylint: disable=broad-exception-caught
            # Fail closed: a broken gate must never allow egress. The exception
            # type is logged, never the prompt text.
            logger.error(
                "classifier inference failed; failing closed",
                extra={"error": type(exc).__name__},
            )
            return Classification(
                label=Sensitivity.CONFIDENTIAL,
                confidence=1.0,
                model="ensemble",
                reason="classifier_error",
            )
        decision = decide_ensemble(
            injection_probability,
            safety_scores,
            self._thresholds,
            prompt_tokens=self._injection.token_count(text),
            has_instruction_marker=instruction_marker(text),
        )
        if decision.is_confidential or not self._rules_floor:
            return decision
        # Deterministic floor: the safety guard models harm, not corporate
        # secrecy, so "strictly confidential: board minutes" scores as harmless
        # content. Explicit markings and domain markers must never depend on a
        # learned notion of harm. The rules can only add CONFIDENTIAL.
        rule_decision = self._classify_rules(text)
        return rule_decision if rule_decision.is_confidential else decision

    def _build_guard(
        self,
        *,
        graph: str,
        guard: GuardConfig,
        provider: str | None,
        default_max_tokens: int,
    ) -> _OnnxGraph:
        """Pick the graph for the resolved provider and load it for one guard."""
        model_path, sha256 = _graph_for_provider(
            provider=provider if provider is not None else "cpu",
            cpu_path=guard.model_path or "",
            cpu_sha256=guard.sha256,
            gpu_path=guard.gpu_path,
            gpu_sha256=guard.gpu_sha256,
        )
        return self._build_graph(
            graph=graph,
            model_path=model_path,
            tokenizer_path=guard.tokenizer_path,
            max_tokens=default_max_tokens if guard.max_tokens is None else guard.max_tokens,
            expected_sha256=sha256,
        )

    @staticmethod
    def _build_graph(
        *,
        graph: str,
        model_path: str,
        tokenizer_path: str | None,
        max_tokens: int,
        expected_sha256: str | None,
    ) -> _OnnxGraph:
        path = Path(model_path).expanduser()
        return _OnnxGraph(
            graph=graph,
            model_path=path,
            tokenizer_path=_resolve_tokenizer(path, tokenizer_path),
            max_tokens=max_tokens,
            expected_sha256=expected_sha256,
        )

    # -- rule fallback ----------------------------------------------------
    def _classify_rules(self, text: str) -> Classification:
        if not text or not text.strip():
            return Classification(
                label=Sensitivity.PUBLIC,
                confidence=0.0,
                model=_RULE_MODEL,
                reason="empty prompt",
            )
        matched: list[str] = []
        total = 0.0
        for rule in _RULES:
            # pylint: disable-next=no-member  # astroid misreads re.Pattern[str]
            if rule.pattern.search(text):
                matched.append(rule.name)
                total += rule.weight

        # total / (total + 2): one weight-3 marker -> 0.60, one weight-2 -> 0.50,
        # two weight-3 markers -> 0.75. Capped below certainty.
        confidence = min(0.99, round(total / (total + 2.0), 4)) if total else 0.0
        label = Sensitivity.CONFIDENTIAL if confidence >= self._threshold else Sensitivity.PUBLIC
        return Classification(
            label=label,
            confidence=confidence,
            model=_RULE_MODEL,
            matched=tuple(sorted(matched)),
            reason="matched: " + ", ".join(sorted(matched)) if matched else "no markers",
        )

    # -- legacy single graph ---------------------------------------------
    def _load_onnx(self) -> None:
        if self._model_path is None:
            raise ClassifierConfigurationError("model path is not configured")
        if not self._model_path.is_file():
            raise ClassifierConfigurationError(f"classifier model not found: {self._model_path}")
        tokenizer_path = self._tokenizer_path or self._model_path.with_name("tokenizer.json")
        if not tokenizer_path.is_file():
            raise ClassifierConfigurationError(f"classifier tokenizer not found: {tokenizer_path}")
        try:
            import onnxruntime
            from tokenizers import Tokenizer
        except ImportError as exc:  # pragma: no cover - dependencies are pinned
            raise ClassifierConfigurationError(
                "onnxruntime and tokenizers are required for the ONNX classifier"
            ) from exc

        try:
            tokenizer = Tokenizer.from_file(str(tokenizer_path))
            tokenizer.enable_truncation(max_length=self._max_tokens)
            session = onnxruntime.InferenceSession(
                str(self._model_path),
                providers=["CPUExecutionProvider"],
            )
        except Exception as exc:
            raise ClassifierConfigurationError(
                f"could not load classifier artefacts from {self._model_path}"
            ) from exc

        self._tokenizer = tokenizer
        self._session = session
        logger.info(
            "ONNX sensitivity classifier ready",
            extra={"model": str(self._model_path), "max_tokens": self._max_tokens},
        )

    def _classify_onnx(self, text: str) -> Classification:
        if self._tokenizer is None or self._session is None:
            raise ClassifierConfigurationError("ONNX classifier is not loaded")
        encoding = self._tokenizer.encode(text or "")
        ids = list(encoding.ids)[: self._max_tokens]
        if not ids:
            ids = [0]
        feeds: dict[str, Any] = {}
        input_names = {item.name for item in self._session.get_inputs()}
        if "input_ids" not in input_names:
            raise ClassifierConfigurationError("ONNX model has no input_ids input")
        feeds["input_ids"] = np.array([ids], dtype=np.int64)
        if "attention_mask" in input_names:
            feeds["attention_mask"] = np.ones((1, len(ids)), dtype=np.int64)
        if "token_type_ids" in input_names:
            feeds["token_type_ids"] = np.zeros((1, len(ids)), dtype=np.int64)

        outputs = self._session.run(None, feeds)
        logits = np.asarray(outputs[0], dtype=np.float64).reshape(-1)
        if logits.size != 2:
            raise ClassifierConfigurationError(
                f"expected 2 output logits [PUBLIC, CONFIDENTIAL], got {logits.size}"
            )
        probabilities = _softmax(logits)
        confidential = float(probabilities[1])
        label = Sensitivity.CONFIDENTIAL if confidential >= self._threshold else Sensitivity.PUBLIC
        return Classification(
            label=label,
            confidence=round(confidential, 4),
            model=self.model_name,
            reason="onnx",
        )

    def __repr__(self) -> str:
        return f"SensitivityClassifier(mode={self.model_name!r}, thresholds={self._thresholds!r})"


def _validate_operating_points(threshold: float, ensemble: EnsembleThresholds) -> None:
    for name, value in (
        ("threshold", threshold),
        ("injection_threshold", ensemble.injection),
        ("short_injection_threshold", ensemble.short_injection),
        ("safety_unsafe_threshold", ensemble.unsafe),
        ("safety_category_threshold", ensemble.category),
    ):
        if not 0.0 <= value <= 1.0:
            raise ValueError(f"{name} must be within [0.0, 1.0]")


def _resolve_tokenizer(model_path: Path, explicit: str | None) -> Path:
    """Find the tokenizer beside the graph or at the repository root."""
    if explicit:
        return Path(explicit).expanduser()
    for candidate in (
        model_path.with_name("tokenizer.json"),
        model_path.parent.parent / "tokenizer.json",
    ):
        if candidate.is_file():
            return candidate
    raise ClassifierConfigurationError(
        f"tokenizer not found next to {model_path}; set the tokenizer path explicitly"
    )


def _windows(ids: list[int], window: int) -> list[list[int]]:
    """Overlapping token windows with a quarter-window stride."""
    if len(ids) <= window:
        return [ids]
    stride = max(1, window // 4)
    return [ids[start : start + window] for start in range(0, len(ids), stride)]


def _graph_for_provider(
    *,
    provider: str,
    cpu_path: str,
    cpu_sha256: str | None,
    gpu_path: str | None,
    gpu_sha256: str | None,
) -> tuple[str, str | None]:
    """Pick the graph that matches the resolved execution provider.

    The int8 graphs are the CPU path; the fp32 graphs are the CUDA path, because
    ``MatMulInteger`` has no CUDA kernel (ADR-011). A CUDA session without a
    configured GPU graph keeps the configured one rather than failing.
    """
    if provider == "cuda" and gpu_path:
        return gpu_path, gpu_sha256
    return cpu_path, cpu_sha256


def _operating_unsafe_threshold(
    *,
    provider: str | None,
    gpu_graph_configured: bool,
    explicit: float | None,
    gpu: float | None,
    default: float,
) -> float:
    """The ``unsafe`` operating point for the selected graph.

    The fp32 GPU graph is calibrated separately (ADR-011 decision 7): it scores
    the benign prompt-engineering explainer 0.570, so the int8 operating point
    of 0.5 would turn it into a false positive. An explicit caller value wins,
    then the GPU value, then the configured default.
    """
    if explicit is not None:
        return explicit
    if provider == "cuda" and gpu_graph_configured and gpu is not None:
        return gpu
    return default


def _provider_choice() -> str:
    """``cuda`` when the resolved provider order leads with CUDA, else ``cpu``."""
    import onnxruntime

    return "cuda" if _execution_providers(onnxruntime)[0] == "CUDAExecutionProvider" else "cpu"


def _preload_cuda(onnxruntime: Any) -> None:
    """Load pip-installed CUDA/cuDNN libraries before a CUDA session opens.

    ``onnxruntime-gpu[cuda,cudnn]`` ships the shared libraries inside the
    environment; without ``preload_dlls()`` the container has to carry an
    ``LD_LIBRARY_PATH`` that points at the wheel tree. A failure is not fatal:
    the session then falls back to the CPU execution provider.
    """
    preload = getattr(onnxruntime, "preload_dlls", None)
    if preload is None:  # pragma: no cover - CPU wheel never reaches here
        return
    try:
        preload()
    except Exception as exc:  # pylint: disable=broad-exception-caught
        logger.warning(
            "CUDA library preload failed; the session may fall back to the CPU",
            extra={"error": type(exc).__name__},
        )


def _execution_providers(onnxruntime: Any) -> list[str]:
    """Resolve the execution provider order from ``CLASSIFIER_EXECUTION_PROVIDER``.

    ADR-011 measured the int8 graphs on both providers: CPU is faster, because
    ``MatMulInteger`` and ``DynamicQuantizeLinear`` have no CUDA kernel and the
    device/CPU copies cost more than the matmuls they surround. ``cpu`` is
    therefore the default. ``cuda`` is opt-in and fails closed when the
    interpreter has no CUDA provider, so an operator never believes a graph is
    on the device while it runs on the CPU. ``auto`` prefers CUDA when present.
    The CUDA order is paired with the fp32 graphs in the constructor, because
    those are the graphs with real CUDA kernels and the ones that meet the
    latency budget on the device.
    """
    available = set(onnxruntime.get_available_providers())
    if "CPUExecutionProvider" not in available:  # pragma: no cover - always present
        raise ClassifierConfigurationError("onnxruntime has no CPU execution provider")

    choice = get_settings().classifier_execution_provider
    if choice == "cpu":
        return ["CPUExecutionProvider"]
    if "CUDAExecutionProvider" not in available:
        if choice == "cuda":
            raise ClassifierConfigurationError(
                "CLASSIFIER_EXECUTION_PROVIDER=cuda but onnxruntime offers no CUDA "
                "provider; install onnxruntime-gpu or set the provider to cpu"
            )
        return ["CPUExecutionProvider"]
    return ["CUDAExecutionProvider", "CPUExecutionProvider"]


def _softmax(logits: np.ndarray) -> np.ndarray:
    shifted = logits - np.max(logits)
    exponentials = np.exp(shifted)
    return np.asarray(exponentials / np.sum(exponentials), dtype=np.float64)


def _sigmoid(logits: np.ndarray) -> np.ndarray:
    # Numerically stable form: 1 / (1 + exp(-x)), split by sign.
    output = np.empty_like(logits, dtype=np.float64)
    positive = logits >= 0
    output[positive] = 1.0 / (1.0 + np.exp(-logits[positive]))
    negative_exp = np.exp(logits[~positive])
    output[~positive] = negative_exp / (1.0 + negative_exp)
    return output


@functools.lru_cache(maxsize=1)
@functools.lru_cache(maxsize=1)
def get_classifier() -> SensitivityClassifier:
    """Process-wide classifier from configuration.

    Cached so startup warm-up and the request path share one instance: the ONNX
    sessions are the expensive part and a second build would pay for them again
    on the first turn (IDEA-067).
    """
    return SensitivityClassifier(ClassifierConfig.from_settings())
