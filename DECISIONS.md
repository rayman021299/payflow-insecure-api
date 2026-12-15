# 📑 Security Architecture Decisions & Triage Log (`payflow-insecure-api`)

**Author(s):** *(Your Name(s))*  
**Target Length:** 1 page maximum — concise, factual, and technical.

---

## 1. Secret Management — Gitleaks, TruffleHog & Revocation

* **Secrets purged via `git-filter-repo`:** suppression du fichier `.env` de l'historique et remplacement des valeurs codées en dur dans `app/config.py` par des variables d'environnement (`os.getenv`). Les anciennes références accessibles ont été contrôlées.
* **TruffleHog active verification proof:** démonstration réalisée avec un token GitHub temporaire sans permissions supplémentaires. TruffleHog a détecté le secret avec `Verified: true` dans un dépôt Git local isolé (`demo.env`). Le token a été révoqué immédiatement après la vérification.
* **Gitleaks:** scan historique final sans détection après configuration de l'allowlist.
* **`.gitleaks.toml` allowlist rationale:** exception limitée au fichier `tests/test_api.py` et à la valeur exacte de la clé Stripe fictive utilisée pour les tests. Les autres détections restent actives.

---

## 2. SAST — False Positive Requalification (`app/main.py`)
* **Endpoint & Semgrep Rule ID:** *(e.g. `GET /invoices/{invoice_id}/etag` — exact rule ID)*
* **Source → Sink Analysis & Business Rationale:** *(explain why MD5 is non-cryptographic here, why the ETag contract must be preserved, and how `# nosemgrep` was documented)*

---

## 3. SCA — Direct vs. Transitive Dependencies & Reachability
* **Concrete example from this repository:** *(e.g. `fastapi` → `starlette`, `requests` → `urllib3`)*
* **Reachability assessment methodology:** *(how to verify whether a vulnerable function is actually reachable at runtime)*

---

## 4. Container Hardening — Before vs. After
| Metric | Initial `Dockerfile` (Vulnerable) | Hardened `Dockerfile` (Multi-Stage / Non-Root) |
| :--- | :---: | :---: |
| **Image Size (MB)** | *(fill in)* | *(fill in)* |
| **Runtime User (`UID`)** | `root (0)` | *(fill in)* |
| **Shell / `curl` / `nc` Present** | Yes | *(fill in)* |
| **Trivy `HIGH` / `CRITICAL` CVEs** | *(fill in)* | *(fill in)* |

---

## 5. Automated Risk Triage — Real Trivy Export vs. Enriched Mock Dataset
* **Raw Trivy output vs. P0–P4 Risk Matrix:** *(explain what metadata a raw SCA scanner lacks — asset exposure, CISA KEV status, code reachability — and why a CVSS 9.8/10.0 `UNREACHABLE` CVE drops to `P4` while an actively exploited CVE escalates to `P0`)*

## 2. Static Application Security Testing — Semgrep (C2)

* **SQL Injection:** remplacement de l'interpolation de `merchant_id` par une requête SQL paramétrée.
* **Command Injection:** suppression de `shell=True` et utilisation d'une liste d'arguments pour `subprocess.check_output`.
* **Unsafe YAML deserialization:** remplacement de `yaml.load()` par `yaml.safe_load()`.
* **MD5 exception:** conservation de MD5 uniquement pour produire l'ETag HTTP attendu par le contrat CDN. Cette utilisation n'est pas destinée à la sécurité cryptographique. Une directive `nosemgrep` documente cette exception.
* **GitHub Actions supply chain:** remplacement des tags et branches mutables par des références SHA complètes.
* **Quality Gate:** scan Semgrep avec `p/default` et `--error`. Les alertes restantes concernent le Dockerfile et le manifeste Kubernetes, dans le périmètre C4/C5.
* **Reporting:** génération d'un rapport SARIF et publication dans GitHub Security, avec conservation du rapport comme artefact.

## 3. Dependency Vulnerability Management — Trivy (C3)

* **Initial assessment:** conservation du rapport initial `triage/trivy_initial_report.json` pour permettre la comparaison avec l'état corrigé et alimenter le triage C6.
* **Before remediation:** le scan Trivy a identifié des vulnérabilités HIGH sur `python-multipart` 0.0.6 et `urllib3` 1.26.16.
* **Remediation:** mise à jour de `python-multipart` vers 0.0.31 et de `urllib3` vers 2.8.0 dans `requirements.txt`.
* **Validation:** le scan après correction ne détecte plus aucune vulnérabilité HIGH ou CRITICAL avec les filtres `--severity HIGH,CRITICAL` et `--ignore-unfixed`. `pip check` ne signale aucun conflit et les six tests passent.
* **Reachability:** le résultat Trivy identifie des dépendances vulnérables, mais ne démontre pas à lui seul que les chemins de code vulnérables sont atteignables. Aucune conclusion d'inatteignabilité n'est revendiquée.
* **Exceptions:** aucune CVE n'est ignorée manuellement dans `.trivyignore`.
* **CI/CD:** workflow Trivy filesystem avec génération SARIF, publication GitHub Security, archivage JSON/SARIF et Quality Gate HIGH/CRITICAL.
