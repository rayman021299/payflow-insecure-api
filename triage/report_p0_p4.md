# Rapport de priorisation P0 a P4

## 1. Comparatif Mock enrichi vs Trivy reel

| Priorite | Mock enrichi | Trivy reel |
| :--- | :---: | :---: |
| P0 | 2 | 0 |
| P1 | 2 | 0 |
| P2 | 2 | 12 |
| P3 | 3 | 16 |
| P4 | 3 | 0 |

Remarque : dans le scan Trivy brut, il manque le contexte d'exposition de l'actif, le statut CISA KEV et la reachability. Du coup sans enrichissement, aucune faille Trivy ne monte en P0 et aucune ne descend en P4.

## 2. Classement — Jeu Mock enrichi (`vuln_export.json`)

| CVE | Package | CVSS | Exploitabilite | Score | Priorite | SLA |
| :--- | :--- | :---: | :--- | :---: | :---: | :--- |
| CVE-2024-24762 | python-multipart@0.0.6 | 9.1 | CISA_KEV_EXPLOITED | 27 | P0 | < 24h |
| CVE-2024-47874 | starlette@0.35.1 | 8.7 | CISA_KEV_EXPLOITED | 18 | P0 | < 24h |
| CVE-2024-37891 | urllib3@1.26.16 | 9.0 | PUBLIC_POC | 12 | P1 | 7j |
| CVE-2024-34064 | jinja2@3.1.2 | 7.5 | PUBLIC_POC | 12 | P1 | 7j |
| CVE-2023-45803 | urllib3@1.26.16 | 7.1 | PUBLIC_POC | 8 | P2 | 30j |
| CVE-2024-35195 | requests@2.31.0 | 7.4 | NO_KNOWN_EXPLOIT | 6 | P2 | 30j |
| CVE-2024-22195 | jinja2@3.1.2 | 7.2 | PUBLIC_POC | 4 | P3 | 90j |
| CVE-2024-53981 | python-multipart@0.0.6 | 5.3 | PUBLIC_POC | 4 | P3 | 90j |
| CVE-2023-43804 | urllib3@1.26.16 | 7.5 | NO_KNOWN_EXPLOIT | 2 | P3 | 90j |
| CVE-2024-47081 | requests@2.31.0 | 3.7 | NO_KNOWN_EXPLOIT | 1 | P4 | Cloture / Unreachable |
| CVE-2024-3094 | xz-utils@5.6.0 | 10.0 | UNREACHABLE | 0 | P4 | Cloture / Unreachable |
| CVE-2023-35116 | jackson-databind@2.14.0 | 9.8 | UNREACHABLE | 0 | P4 | Cloture / Unreachable |

## 3. Classement — Scan Trivy reel (`trivy_initial_report.json`)

| CVE | Package | Severite | CVSS | Score | Priorite | SLA |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| CVE-2023-43804 | urllib3@1.26.16 | HIGH | 8.1 | 6 | P2 | 30j |
| CVE-2026-97687 | urllib3@1.26.16 | HIGH | 8.1 | 6 | P2 | 30j |
| CVE-2024-24762 | python-multipart@0.0.6 | HIGH | 7.5 | 6 | P2 | 30j |
| CVE-2024-53981 | python-multipart@0.0.6 | HIGH | 7.5 | 6 | P2 | 30j |
| CVE-2026-24486 | python-multipart@0.0.6 | HIGH | 7.5 | 6 | P2 | 30j |
| CVE-2026-42561 | python-multipart@0.0.6 | HIGH | 7.5 | 6 | P2 | 30j |
| CVE-2026-53539 | python-multipart@0.0.6 | HIGH | 7.5 | 6 | P2 | 30j |
| CVE-2025-66418 | urllib3@1.26.16 | HIGH | 7.5 | 6 | P2 | 30j |
| CVE-2025-66471 | urllib3@1.26.16 | HIGH | 7.5 | 6 | P2 | 30j |
| CVE-2026-21441 | urllib3@1.26.16 | HIGH | 7.5 | 6 | P2 | 30j |
| CVE-2026-97689 | urllib3@1.26.16 | HIGH | 7.5 | 6 | P2 | 30j |
| CVE-2026-44431 | urllib3@1.26.16 | HIGH | 5.3 | 6 | P2 | 30j |
| CVE-2024-56201 | jinja2@3.1.2 | MEDIUM | 8.8 | 3 | P3 | 90j |
| CVE-2025-27516 | jinja2@3.1.2 | MEDIUM | 8.8 | 3 | P3 | 90j |
| CVE-2024-56326 | jinja2@3.1.2 | MEDIUM | 7.8 | 3 | P3 | 90j |
| CVE-2025-71176 | pytest@8.0.0 | MEDIUM | 6.8 | 3 | P3 | 90j |
| CVE-2024-37891 | urllib3@1.26.16 | MEDIUM | 6.5 | 3 | P3 | 90j |
| CVE-2024-22195 | jinja2@3.1.2 | MEDIUM | 6.1 | 3 | P3 | 90j |
| CVE-2025-50181 | urllib3@1.26.16 | MEDIUM | 6.1 | 3 | P3 | 90j |
| CVE-2024-35195 | requests@2.31.0 | MEDIUM | 5.6 | 3 | P3 | 90j |
| CVE-2026-25645 | requests@2.31.0 | MEDIUM | 5.5 | 3 | P3 | 90j |
| CVE-2024-34064 | jinja2@3.1.2 | MEDIUM | 5.4 | 3 | P3 | 90j |
| CVE-2026-40347 | python-multipart@0.0.6 | MEDIUM | 5.3 | 3 | P3 | 90j |
| CVE-2026-53537 | python-multipart@0.0.6 | LOW | 5.3 | 3 | P3 | 90j |
| CVE-2024-47081 | requests@2.31.0 | MEDIUM | 5.3 | 3 | P3 | 90j |
| CVE-2023-45803 | urllib3@1.26.16 | MEDIUM | 4.2 | 3 | P3 | 90j |
| CVE-2026-53538 | python-multipart@0.0.6 | LOW | 3.7 | 3 | P3 | 90j |
| CVE-2026-53540 | python-multipart@0.0.6 | LOW | 3.7 | 3 | P3 | 90j |
