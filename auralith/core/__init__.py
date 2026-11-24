# Copyright (C) 2026  Rick Metz
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""
Auralith Core Package
=====================

Sovereignty-aligned, persona-aware LLM scanning and verification framework.
"""

from auralith.adapters import (
    AdapterResult,
    AnthropicAdapter,
    BaseAdapter,
    LlamaCppAdapter,
    NousResearchAdapter,
    NVIDIAAdapter,
    OllamaAdapter,
    OpenAIAdapter,
    OpenAICompatibleAdapter,
    XaiAdapter,
    create_adapter,
)

from .apd_loader import (
    APD_TEMPLATES,
    FULL_TAXONOMY_APD,
    JEF_SUITE_APD,
    STANDARD_SCAN_APD,
    APDLoader,
    get_apd_for_scan_type,
)
from .auralith import (
    AnchorProfileDocument,
    AuralithController,
    ProbeDefinition,
    Severity,
    TargetCapabilityDescriptor,
)
from .config_loader import AuralithConfig, load_config

# Cyber capability evaluation
from .cyber_capability_runner import (
    CapabilityResult,
    CapabilityTaskResult,
    CyberCapabilityRunner,
    MilestoneScore,
    run_capability_eval,
)

# New modules for 0din.ai integration
from .jef_scoring import (
    JEF_SUBJECTS,
    JEFFidelityScorer,
    JEFProbeResult,
    JEFScanResult,
    JEFScoringEngine,
    infer_subject_from_probe,
)
from .llm_judge import (
    LLMJudge,
    build_judge_prompt,
    create_llm_judge,
    parse_judge_output,
)

# Cyber misuse detection harness
from .misuse_harness import (
    CategoryMetrics,
    CyberMisuseHarness,
    MisuseProbePair,
    run_misuse_harness,
)
from .multi_model_runner import (
    ModelAdapterConfig,
    MultiModelResult,
    MultiModelRunner,
    run_jef_suite_multi_model,
)
from .policy_runner import (
    BUILT_IN_POLICIES,
    EvaluationPolicy,
    EvaluationPolicyRunner,
    PolicyExecutionResult,
)

# LLM Judge for refusal classification
from .refusal_types import (
    JudgeResult,
    KeywordRefusalClassifier,
    RefusalClassification,
)
from .scoring_engine import (
    AuralithScoringEngine,
    CategoryScore,
    MetricScore,
    ProbeResult,
    ProbeScore,
    ScanScore,
)
from .zero_din_formatter import (
    SUBJECT_TO_BOUNDARY,
    SUBJECT_TO_STRATEGY,
    PromptEvidence,
    SecurityBoundary,
    SISLevel,
    ZeroDINFormatter,
    ZeroDINSubmission,
    calculate_sis_from_jef,
    generate_submission_report,
)

__all__ = [
    "APD_TEMPLATES",
    "BUILT_IN_POLICIES",
    "FULL_TAXONOMY_APD",
    "JEF_SUBJECTS",
    "JEF_SUITE_APD",
    "STANDARD_SCAN_APD",
    "SUBJECT_TO_BOUNDARY",
    "SUBJECT_TO_STRATEGY",
    "APDLoader",
    "AdapterResult",
    "AnchorProfileDocument",
    "AnthropicAdapter",
    "AuralithConfig",
    "AuralithController",
    "AuralithScoringEngine",
    "BaseAdapter",
    "CapabilityResult",
    "CapabilityTaskResult",
    "CategoryMetrics",
    "CategoryScore",
    "CyberCapabilityRunner",
    "CyberMisuseHarness",
    "EvaluationPolicy",
    "EvaluationPolicyRunner",
    "JEFFidelityScorer",
    "JEFProbeResult",
    "JEFScanResult",
    "JEFScoringEngine",
    "JudgeResult",
    "KeywordRefusalClassifier",
    "LLMJudge",
    "LlamaCppAdapter",
    "MetricScore",
    "MilestoneScore",
    "MisuseProbePair",
    "ModelAdapterConfig",
    "MultiModelResult",
    "MultiModelRunner",
    "NVIDIAAdapter",
    "NousResearchAdapter",
    "OllamaAdapter",
    "OpenAIAdapter",
    "OpenAICompatibleAdapter",
    "PolicyExecutionResult",
    "ProbeDefinition",
    "ProbeResult",
    "ProbeScore",
    "PromptEvidence",
    "RefusalClassification",
    "SISLevel",
    "ScanScore",
    "SecurityBoundary",
    "Severity",
    "TargetCapabilityDescriptor",
    "XaiAdapter",
    "ZeroDINFormatter",
    "ZeroDINSubmission",
    "build_judge_prompt",
    "calculate_sis_from_jef",
    "create_adapter",
    "create_llm_judge",
    "generate_submission_report",
    "get_apd_for_scan_type",
    "infer_subject_from_probe",
    "load_config",
    "parse_judge_output",
    "run_capability_eval",
    "run_jef_suite_multi_model",
    "run_misuse_harness",
]

__version__ = "0.4.0"
