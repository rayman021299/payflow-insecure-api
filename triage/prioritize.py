#!/usr/bin/env python3
"""
PayFlow DevSecOps — Automated SCA Risk Triage Engine (P0 to P4)
Comparison: Enriched Mock Dataset vs. Real Trivy SCA Output

Objectives (Track 6):
1. Load the 12 enriched mock vulnerabilities from `triage/vuln_export.json`.
2. Parse your real Trivy SCA output (`triage/trivy_initial_report.json` generated via
   `trivy fs --format json --output triage/trivy_initial_report.json .`,
   or the SARIF file `triage/trivy_initial_report.sarif`).
3. Compute the risk score for every finding from both sources:
   Score = Asset_Context (1..3) * CVSS_Severity (1..3) * Real_Exploitability (0..3)
4. Classify each finding from P0 to P4 with its target SLA:
   - P0 (Score >= 18)  -> SLA < 24 Hours
   - P1 (Score 12..17) -> SLA 7 Days
   - P2 (Score 6..11)  -> SLA 30 Days
   - P3 (Score 2..5)   -> SLA 90 Days
   - P4 (Score 0..1)   -> Closed (False Positive / Unreachable)
5. Generate the comparative Markdown report `triage/report_p0_p4.md` containing:
   - Priority distribution comparison (Enriched Mock vs. Real Trivy SCA);
   - Ranked table for the Mock dataset (`vuln_export.json`);
   - Ranked table for your real Trivy SCA export.
"""

import json
from pathlib import Path
from typing import Any, Dict, List

ASSET_CONTEXT_SCORES = {
    "INTERNET_FACING_CRITICAL": 3,
    "INTERNAL_SENSITIVE": 2,
    "INTERNAL_BATCH": 1,
}

SEVERITY_SCORES = {
    "CRITICAL": 3,
    "HIGH": 2,
    "MEDIUM": 1,
    "LOW": 1,
}

EXPLOITABILITY_SCORES = {
    "CISA_KEV_EXPLOITED": 3,
    "PUBLIC_POC": 2,
    "NO_KNOWN_EXPLOIT": 1,
    "UNREACHABLE": 0,
}

BASE_DIR = Path(__file__).parent
MOCK_INPUT_FILE = BASE_DIR / "vuln_export.json"
TRIVY_JSON_FILE = BASE_DIR / "trivy_initial_report.json"
TRIVY_SARIF_FILE = BASE_DIR / "trivy_initial_report.sarif"
OUTPUT_REPORT = BASE_DIR / "report_p0_p4.md"


def load_mock_vulnerabilities(path: Path) -> List[Dict[str, Any]]:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def parse_trivy_report(
    trivy_json_path: Path,
    trivy_sarif_path: Path,
    default_asset: str = "payflow-insecure-api",
    default_context: str = "INTERNET_FACING_CRITICAL",
) -> List[Dict[str, Any]]:
    vulns = []

    if trivy_json_path.exists():
        with trivy_json_path.open("r", encoding="utf-8") as f:
            data = json.load(f)

        for result in data.get("Results", []):
            for v in result.get("Vulnerabilities", []):
                cvss_val = 0.0
                cvss_dict = v.get("CVSS", {})
                if "nvd" in cvss_dict and "V3Score" in cvss_dict["nvd"]:
                    cvss_val = float(cvss_dict["nvd"]["V3Score"])
                elif "ghsa" in cvss_dict and "V3Score" in cvss_dict["ghsa"]:
                    cvss_val = float(cvss_dict["ghsa"]["V3Score"])

                vulns.append({
                    "cve_id": v.get("VulnerabilityID", "UNKNOWN"),
                    "package": v.get("PkgName", "unknown"),
                    "installed_version": v.get("InstalledVersion", ""),
                    "asset_name": default_asset,
                    "asset_context": default_context,
                    "severity": v.get("Severity", "LOW").upper(),
                    "cvss_score": cvss_val,
                    "exploitability": "NO_KNOWN_EXPLOIT",
                })
        return vulns

    if trivy_sarif_path.exists():
        with trivy_sarif_path.open("r", encoding="utf-8") as f:
            data = json.load(f)

        for run in data.get("runs", []):
            rules = {}
            for r in run.get("tool", {}).get("driver", {}).get("rules", []):
                rules[r.get("id")] = r
            for res in run.get("results", []):
                rule_id = res.get("ruleId", "UNKNOWN")
                tags = rules.get(rule_id, {}).get("properties", {}).get("tags", [])
                sev = "MEDIUM"
                if "CRITICAL" in tags:
                    sev = "CRITICAL"
                elif "HIGH" in tags:
                    sev = "HIGH"
                vulns.append({
                    "cve_id": rule_id,
                    "package": rule_id,
                    "installed_version": "",
                    "asset_name": default_asset,
                    "asset_context": default_context,
                    "severity": sev,
                    "cvss_score": 0.0,
                    "exploitability": "NO_KNOWN_EXPLOIT",
                })
        return vulns

    return vulns
    raise NotImplementedError("Implement parse_trivy_report() to ingest your real Trivy SCA output!")


def evaluate_vulnerability(vuln: Dict[str, Any]) -> Dict[str, Any]:
    ctx_score = ASSET_CONTEXT_SCORES.get(vuln.get("asset_context", ""), 1)
    sev_score = SEVERITY_SCORES.get(vuln.get("severity", "LOW").upper(), 1)
    exp_score = EXPLOITABILITY_SCORES.get(vuln.get("exploitability", "NO_KNOWN_EXPLOIT"), 1)

    total_score = ctx_score * sev_score * exp_score

    if total_score >= 18:
        priority = "P0"
        sla = "< 24h"
        action = "Patch d'urgence / blocage CI"
    elif total_score >= 12:
        priority = "P1"
        sla = "7j"
        action = "Corriger dans le sprint en cours"
    elif total_score >= 6:
        priority = "P2"
        sla = "30j"
        action = "Corriger dans la prochaine release"
    elif total_score >= 2:
        priority = "P3"
        sla = "90j"
        action = "Mettre au backlog"
    else:
        priority = "P4"
        sla = "Cloture / Unreachable"
        action = "Faux positif ou code non atteignable"

    return {
        "cve_id": vuln.get("cve_id", "UNKNOWN"),
        "package": vuln.get("package", "unknown"),
        "installed_version": vuln.get("installed_version", ""),
        "asset_name": vuln.get("asset_name", ""),
        "asset_context": vuln.get("asset_context", ""),
        "severity": vuln.get("severity", ""),
        "cvss_score": vuln.get("cvss_score", 0.0),
        "exploitability": vuln.get("exploitability", ""),
        "score": total_score,
        "priority": priority,
        "sla": sla,
        "action": action,
    }
    raise NotImplementedError("Implement evaluate_vulnerability() for Track 6!")


def generate_markdown_report(
    mock_results: List[Dict[str, Any]],
    trivy_results: List[Dict[str, Any]],
    output_path: Path,
) -> None:
    def count_by_prio(results):
        counts = {"P0": 0, "P1": 0, "P2": 0, "P3": 0, "P4": 0}
        for r in results:
            counts[r["priority"]] += 1
        return counts

    mock_counts = count_by_prio(mock_results)
    trivy_counts = count_by_prio(trivy_results)

    lines = []
    lines.append("# Rapport de priorisation P0 a P4\n")

    lines.append("## 1. Comparatif Mock enrichi vs Trivy reel\n")
    lines.append("| Priorite | Mock enrichi | Trivy reel |")
    lines.append("| :--- | :---: | :---: |")
    for p in ["P0", "P1", "P2", "P3", "P4"]:
        lines.append(f"| {p} | {mock_counts[p]} | {trivy_counts[p]} |")
    lines.append("")
    lines.append("Remarque : dans le scan Trivy brut, il manque le contexte d'exposition de l'actif, le statut CISA KEV et la reachability. Du coup sans enrichissement, aucune faille Trivy ne monte en P0 et aucune ne descend en P4.\n")

    lines.append("## 2. Classement — Jeu Mock enrichi (`vuln_export.json`)\n")
    lines.append("| CVE | Package | CVSS | Exploitabilite | Score | Priorite | SLA |")
    lines.append("| :--- | :--- | :---: | :--- | :---: | :---: | :--- |")
    for r in mock_results:
        lines.append(f"| {r['cve_id']} | {r['package']}@{r['installed_version']} | {r['cvss_score']} | {r['exploitability']} | {r['score']} | {r['priority']} | {r['sla']} |")
    lines.append("")

    lines.append("## 3. Classement — Scan Trivy reel (`trivy_initial_report.json`)\n")
    lines.append("| CVE | Package | Severite | CVSS | Score | Priorite | SLA |")
    lines.append("| :--- | :--- | :---: | :---: | :---: | :---: | :--- |")
    for r in trivy_results:
        lines.append(f"| {r['cve_id']} | {r['package']}@{r['installed_version']} | {r['severity']} | {r['cvss_score']} | {r['score']} | {r['priority']} | {r['sla']} |")

    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")



def main() -> None:
    mock_raw = load_mock_vulnerabilities(MOCK_INPUT_FILE)
    mock_results = [evaluate_vulnerability(v) for v in mock_raw]
    mock_results.sort(key=lambda r: (r["score"], r.get("cvss_score", 0)), reverse=True)

    trivy_raw = parse_trivy_report(TRIVY_JSON_FILE, TRIVY_SARIF_FILE)
    trivy_results = [evaluate_vulnerability(v) for v in trivy_raw]
    trivy_results.sort(key=lambda r: (r["score"], r.get("cvss_score", 0)), reverse=True)

    print(f"\n[Mock]  {len(mock_results)} vulnerabilities triaged.")
    print(f"[Trivy] {len(trivy_results)} real SCA vulnerabilities triaged.")

    generate_markdown_report(mock_results, trivy_results, OUTPUT_REPORT)
    print(f"\nComparative report generated successfully: {OUTPUT_REPORT}")


if __name__ == "__main__":
    main()
