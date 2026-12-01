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
Auralith Adapters Package
=========================

Model adapters for NVIDIA NIM, Nous Research, OpenAI-compatible, Anthropic,
OpenAI, and xAI endpoints.

NOTE: Anthropic, OpenAI, and Xai adapters are scaffolded but UNTESTED.
No provider access is available in this environment. Do not claim verified
status until tested against live endpoints.
"""

from .adapter_interface import (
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

__all__ = [
    "AdapterResult",
    "AnthropicAdapter",
    "BaseAdapter",
    "LlamaCppAdapter",
    "NVIDIAAdapter",
    "NousResearchAdapter",
    "OllamaAdapter",
    "OpenAIAdapter",
    "OpenAICompatibleAdapter",
    "XaiAdapter",
    "create_adapter",
]
