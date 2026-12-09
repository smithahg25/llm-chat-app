import re
from typing import Any

from app.schemas.rag import SecurityMetadata

_SARIF_LEVEL_TO_SEVERITY = {
    "error": "HIGH",
    "warning": "MEDIUM",
    "note": "LOW",
    "none": "INFO",
}

_CWE_PATTERN = re.compile(r"CWE-\d+", re.IGNORECASE)


class SarifParseError(ValueError):
    """Raised when a SARIF 2.1.0 report is malformed or contains no readable runs."""


def _extract_cwe(rule: dict[str, Any], result: dict[str, Any]) -> str | None:
    """Extract a CWE identifier from SARIF rule tags, relationships, or message text."""
    candidates: list[str] = []
    props = rule.get("properties") or {}
    tags = props.get("tags") or []
    if isinstance(tags, list):
        candidates.extend(str(t) for t in tags)

    for rel in rule.get("relationships") or []:
        target = (rel or {}).get("target") or {}
        if target.get("id"):
            candidates.append(str(target["id"]))

    for text_field in (
        (rule.get("shortDescription") or {}).get("text"),
        (rule.get("fullDescription") or {}).get("text"),
        (result.get("message") or {}).get("text"),
    ):
        if text_field:
            candidates.append(str(text_field))

    for item in candidates:
        match = _CWE_PATTERN.search(item)
        if match:
            return match.group(0).upper()
    return None


def parse_sarif_report(sarif: dict[str, Any]) -> tuple[str, SecurityMetadata]:
    """Parse a SARIF 2.1.0 dictionary into structured finding text and SecurityMetadata."""
    if not isinstance(sarif, dict):
        raise SarifParseError("SARIF report must be a JSON object.")

    version = str(sarif.get("version") or "").strip()
    if version != "2.1.0":
        raise SarifParseError(f"Unsupported SARIF version '{version or 'missing'}'; expected '2.1.0'.")

    runs = sarif.get("runs")
    if not isinstance(runs, list) or len(runs) == 0:
        raise SarifParseError("SARIF report must contain a non-empty 'runs' array.")

    sections: list[str] = []
    extracted_cwes: list[str] = []
    highest_severity: str | None = None
    severity_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
    first_tool_name: str | None = None

    for run_idx, run in enumerate(runs, start=1):
        if not isinstance(run, dict):
            continue

        driver = ((run.get("tool") or {}).get("driver") or {})
        tool_name = str(driver.get("name") or "Unknown Scanner")
        tool_version = str(driver.get("version") or driver.get("semanticVersion") or "unknown")
        if first_tool_name is None:
            first_tool_name = f"{tool_name} ({tool_version})"

        rules_by_id: dict[str, dict[str, Any]] = {}
        for rule in driver.get("rules") or []:
            if isinstance(rule, dict) and rule.get("id"):
                rules_by_id[str(rule["id"])] = rule

        results = run.get("results") or []
        if not isinstance(results, list):
            continue

        sections.append(f"## SARIF Run {run_idx} — Tool: {tool_name} {tool_version} ({len(results)} findings)")

        for res_idx, result in enumerate(results, start=1):
            if not isinstance(result, dict):
                continue

            rule_id = str(result.get("ruleId") or "UNKNOWN-RULE")
            rule_meta = rules_by_id.get(rule_id, {})

            raw_level = str(result.get("level") or (rule_meta.get("defaultConfiguration") or {}).get("level") or "warning").lower()
            props_sev = str((result.get("properties") or {}).get("security-severity") or (rule_meta.get("properties") or {}).get("security-severity") or "").strip()
            severity = _SARIF_LEVEL_TO_SEVERITY.get(raw_level, "MEDIUM")
            if props_sev:
                try:
                    score = float(props_sev)
                    if score >= 9.0:
                        severity = "CRITICAL"
                    elif score >= 7.0:
                        severity = "HIGH"
                    elif score >= 4.0:
                        severity = "MEDIUM"
                    else:
                        severity = "LOW"
                except ValueError:
                    pass

            if highest_severity is None or severity_rank.get(severity, 0) > severity_rank.get(highest_severity, 0):
                highest_severity = severity

            message = str((result.get("message") or {}).get("text") or "No finding message provided.").strip()

            # Location extraction
            file_uri = "N/A"
            start_line = "N/A"
            locations = result.get("locations") or []
            if isinstance(locations, list) and locations:
                phys = (locations[0] or {}).get("physicalLocation") or {}
                file_uri = str(((phys.get("artifactLocation") or {}).get("uri")) or "N/A")
                start_line = str(((phys.get("region") or {}).get("startLine")) or "N/A")

            cwe = _extract_cwe(rule_meta, result)
            if cwe and cwe not in extracted_cwes:
                extracted_cwes.append(cwe)

            rule_desc = str(
                (rule_meta.get("fullDescription") or {}).get("text")
                or (rule_meta.get("shortDescription") or {}).get("text")
                or "N/A"
            ).strip()
            remediation = str(
                (rule_meta.get("help") or {}).get("text")
                or (rule_meta.get("help") or {}).get("markdown")
                or "N/A"
            ).strip()

            sections.append(
                "\n".join(
                    [
                        f"### Finding {res_idx}: {rule_id}",
                        f"- Tool: {tool_name} {tool_version}",
                        f"- Severity: {severity} (SARIF level: {raw_level})",
                        f"- CWE: {cwe or 'N/A'}",
                        f"- Location: {file_uri}:{start_line}",
                        f"- Message: {message}",
                        f"- Rule Description: {rule_desc}",
                        f"- Remediation Guidance: {remediation}",
                    ]
                )
            )

    if not sections:
        raise SarifParseError("SARIF report contains no extractable findings or run metadata.")

    metadata = SecurityMetadata(
        cwe_id=extracted_cwes[0] if extracted_cwes else None,
        severity=highest_severity,
        affected_product=first_tool_name,
        document_type="sarif_report",
    )
    return "\n\n".join(sections), metadata

