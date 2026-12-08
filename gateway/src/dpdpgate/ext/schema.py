"""Extension file formats, schema version 1.

These models are the contract with extension authors (mostly AI agents). Every field has a
description because `dpdpgate ext schema` publishes them as JSON Schema. Changing a field's
meaning needs a new schema_version.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

SCHEMA_VERSION = 1

ID = r"^[a-z][a-z0-9_-]*(\.[a-z0-9_-]+)*$"
LABEL = r"^[A-Z][A-Z0-9_]{1,31}$"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Manifest(_Strict):
    """extension.yaml at the root of the extension folder."""

    schema_version: Literal[1] = Field(description="Extension format version. Always 1 for now.")
    id: str = Field(
        pattern=ID,
        description="Unique, lowercase, dot-separated, e.g. 'acme.bank'. Every detector, pack "
        "and rule id in this extension must start with this id followed by a dot.",
    )
    version: str = Field(description="Version of this extension, semver, e.g. '1.0.0'.")
    requires: str = Field(
        default=">=0.1",
        description="DPDP Gate versions this extension works with (PEP 440), e.g. '>=0.2,<1'.",
    )
    name: str = Field(description="Human readable name.")
    description: str = Field(default="", description="What this extension protects and for whom.")
    owner: str = Field(default="", description="Team or contact responsible for it.")


class Examples(_Strict):
    match: list[str] = Field(
        min_length=1,
        description="Texts in which this detector MUST find at least one value. "
        "Use only fake data.",
    )
    no_match: list[str] = Field(
        min_length=1,
        description="Texts in which it must find NOTHING: near misses, wrong check digits, "
        "look-alikes. These keep false positives out.",
    )


class DetectorSpec(_Strict):
    """detectors/*.yaml: one detector per file."""

    id: str = Field(pattern=ID, description="'<extension id>.<name>', e.g. 'acme.bank.cif'.")
    label: str = Field(
        pattern=LABEL,
        description="Placeholder label: CUSTOMER_ID gives [CUSTOMER_ID_1] in prompts.",
    )
    description: str = Field(default="", description="What this identifier is.")
    pattern: str = Field(
        min_length=1,
        max_length=2000,
        description="RE2 regular expression (no lookaround or backreferences). Matched against "
        "the text; use 'boundary' rather than lookarounds to avoid matching inside longer tokens.",
    )
    ignore_case: bool = Field(default=False, description="Case-insensitive pattern.")
    boundary: Literal["alnum", "digit", "word", "none"] = Field(
        default="alnum",
        description="Reject a match touching this kind of character on either side. 'alnum' "
        "(default): letters/digits; 'digit': digits only; 'word': letters, digits, underscore.",
    )
    normalize: Literal["strip_separators", "digits", "none"] = Field(
        default="strip_separators",
        description="What the validator sees: 'strip_separators' removes spaces, hyphens and "
        "dots; 'digits' keeps digits only; 'none' passes the match unchanged.",
    )
    validate_with: Literal["luhn", "verhoeff", "gstin", "mod97", "none"] = Field(
        default="none",
        alias="validate",
        description="Check-digit algorithm the normalised match must pass.",
    )
    confidence: float = Field(default=0.8, ge=0, le=1, description="Confidence of a match.")
    context: list[str] = Field(
        default_factory=list,
        description="Words that, near a match, make it more likely to be this identifier.",
    )
    context_confidence: float | None = Field(
        default=None, ge=0, le=1, description="Confidence when a context word is nearby."
    )
    context_window: int = Field(
        default=40, ge=1, le=500, description="Characters searched for context."
    )
    require_context: bool = Field(
        default=False,
        description="Only report matches with a context word nearby. Use for weak formats "
        "such as plain digit runs.",
    )
    examples: Examples = Field(
        description="Required tests; the extension does not load if any fail."
    )

    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)
