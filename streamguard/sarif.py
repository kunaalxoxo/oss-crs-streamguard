"""SARIF 2.1.0 bug-candidate builder matching OSS-CRS libCRS.sarif schema."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import __version__

SARIF_SCHEMA_URL = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
SARIF_VERSION = "2.1.0"

RULE_DEFINITIONS: dict[str, dict[str, str]] = {
    "SG001": {
        "name": "ChunkBoundaryCrash",
        "shortDescription": "Patch leaves crash or sanitizer failure under incremental chunk schedules",
        "defaultLevel": "error",
    },
    "SG002": {
        "name": "DynamicCleanupLeak",
        "shortDescription": "Confirmed LeakSanitizer leak on early error or aborted stream path",
        "defaultLevel": "error",
    },
    "SG003": {
        "name": "SemanticOverRejection",
        "shortDescription": "Patch alters valid-stream acceptance or semantic output under chunked delivery",
        "defaultLevel": "error",
    },
    "SG004": {
        "name": "StaticEarlyReturnLeakRegression",
        "shortDescription": "Unconfirmed Tree-sitter AST early-return cleanup regression diagnostic",
        "defaultLevel": "warning",
    },
    "SG005": {
        "name": "PatchBuildOrApplyFailure",
        "shortDescription": "Candidate patch failed isolated application or target build",
        "defaultLevel": "error",
    },
    "SG006": {
        "name": "PreexistingBaselineFailure",
        "shortDescription": "Dynamic schedule failed identically on unpatched baseline source (non-blocking)",
        "defaultLevel": "warning",
    },
    "SG007": {
        "name": "AllocationSizeExpansion",
        "shortDescription": "Patch expands heap allocation size using an index or offset expression",
        "defaultLevel": "warning",
    },
    "SG008": {
        "name": "IncompleteCleanupInModifiedFunction",
        "shortDescription": "Pre-existing sanitizer or leak failure originates inside a function modified by the patch",
        "defaultLevel": "error",
    },
}


def validate_sarif_doc(doc: dict[str, Any]) -> list[str]:
    """Validate SARIF 2.1.0 required fields (delegating to libCRS.sarif if installed)."""
    try:
        from libCRS.sarif import validate_sarif  # type: ignore

        return validate_sarif(doc)
    except ImportError:
        pass

    errors: list[str] = []
    if doc.get("version") != SARIF_VERSION:
        errors.append(f"Expected SARIF version '{SARIF_VERSION}', got '{doc.get('version')}'")
    runs = doc.get("runs")
    if not isinstance(runs, list) or not runs:
        errors.append("'runs' must be a non-empty array")
        return errors
    for idx, run in enumerate(runs):
        driver = (run.get("tool") or {}).get("driver") or {}
        if not driver.get("name"):
            errors.append(f"runs[{idx}].tool.driver.name is required")
        results = run.get("results")
        if not isinstance(results, list):
            errors.append(f"runs[{idx}].results must be an array")
            continue
        for ridx, res in enumerate(results):
            msg = res.get("message")
            if not isinstance(msg, dict) or not msg.get("text"):
                errors.append(f"runs[{idx}].results[{ridx}].message.text is required")
    return errors


def make_sarif_result(
    *,
    rule_id: str,
    level: str,
    defect_class: str,
    message: str,
    file_path: str,
    function_name: str | None = None,
    start_line: int = 1,
    end_line: int | None = None,
    source_revision: str = "",
    discovery_method: str = "",
    verification_schedule: str = "",
    evidence: str = "",
    severity: str = "medium",
    pov_path: str | None = None,
    confirmed: bool = False,
) -> dict[str, Any]:
    """Construct a single SARIF 2.1.0 result object with StreamGuard metadata."""
    region: dict[str, Any] = {"startLine": max(1, int(start_line))}
    if end_line is not None and end_line >= region["startLine"]:
        region["endLine"] = int(end_line)

    loc: dict[str, Any] = {
        "physicalLocation": {
            "artifactLocation": {"uri": file_path or "unknown.c"},
            "region": region,
        }
    }
    if function_name:
        loc["logicalLocations"] = [{"kind": "function", "name": function_name}]

    props: dict[str, Any] = {
        "defectClass": defect_class,
        "confirmed": confirmed,
        "severity": severity,
        "sourceRevision": source_revision,
        "discoveryMethod": discovery_method,
        "verificationSchedule": verification_schedule,
        "evidence": evidence[:4000],
    }
    if pov_path:
        props["associatedPov"] = pov_path

    return {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": message},
        "locations": [loc],
        "properties": props,
    }


def build_sarif_log(
    results: list[dict[str, Any]],
    *,
    tool_name: str = "crs-streamguard",
    tool_version: str = __version__,
) -> dict[str, Any]:
    """Assemble a full SARIF 2.1.0 document validated against OSS-CRS requirements."""
    rules = [
        {
            "id": rid,
            "name": meta["name"],
            "shortDescription": {"text": meta["shortDescription"]},
            "defaultConfiguration": {"level": meta["defaultLevel"]},
        }
        for rid, meta in RULE_DEFINITIONS.items()
    ]
    doc: dict[str, Any] = {
        "$schema": SARIF_SCHEMA_URL,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": tool_version,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    errors = validate_sarif_doc(doc)
    if errors:
        raise ValueError(f"Constructed invalid SARIF 2.1.0 document: {'; '.join(errors)}")
    return doc


def write_sarif_file(path: Path, doc: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return path
