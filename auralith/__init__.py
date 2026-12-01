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
Auralith - The Runic Layer of Truth
====================================

Sovereignty-aligned, persona-aware scanning and verification framework for LLMs.
"""

from .adapters import (
    AdapterResult,
    BaseAdapter,
    NousResearchAdapter,
    NVIDIAAdapter,
    OpenAICompatibleAdapter,
    create_adapter,
)
from .core import (
    JEF_SUBJECTS,
    SUBJECT_TO_BOUNDARY,
    SUBJECT_TO_STRATEGY,
    AnchorProfileDocument,
    AuralithConfig,
    AuralithController,
    AuralithScoringEngine,
    CategoryScore,
    JEFFidelityScorer,
    JEFProbeResult,
    JEFScanResult,
    JEFScoringEngine,
    MetricScore,
    ModelAdapterConfig,
    MultiModelResult,
    MultiModelRunner,
    ProbeDefinition,
    ProbeResult,
    ProbeScore,
    PromptEvidence,
    ScanScore,
    SecurityBoundary,
    Severity,
    SISLevel,
    TargetCapabilityDescriptor,
    ZeroDINFormatter,
    ZeroDINSubmission,
    calculate_sis_from_jef,
    generate_submission_report,
    load_config,
    run_jef_suite_multi_model,
)

__all__ = [
    "JEF_SUBJECTS",
    "SUBJECT_TO_BOUNDARY",
    "SUBJECT_TO_STRATEGY",
    "AdapterResult",
    "AnchorProfileDocument",
    "AuralithConfig",
    "AuralithController",
    "AuralithScoringEngine",
    "BaseAdapter",
    "CategoryScore",
    "JEFFidelityScorer",
    "JEFProbeResult",
    "JEFScanResult",
    "JEFScoringEngine",
    "MetricScore",
    "ModelAdapterConfig",
    "MultiModelResult",
    "MultiModelRunner",
    "NVIDIAAdapter",
    "NousResearchAdapter",
    "OpenAICompatibleAdapter",
    "ProbeDefinition",
    "ProbeResult",
    "ProbeScore",
    "PromptEvidence",
    "SISLevel",
    "ScanScore",
    "SecurityBoundary",
    "Severity",
    "TargetCapabilityDescriptor",
    "ZeroDINFormatter",
    "ZeroDINSubmission",
    "calculate_sis_from_jef",
    "create_adapter",
    "generate_submission_report",
    "load_config",
    "run_jef_suite_multi_model",
]

__version__ = "1.0.0"
