# Security Architecture Decisions & Triage Log (`payflow-insecure-api`)

**Author(s):** Sylvain, Fatou FADIABA  
**Target Length:** 1 page maximum — concise, factual, and technical.

---

## 1. Secret Management — Gitleaks, TruffleHog & Revocation
* **Secrets purged via `git-filter-repo`:** suppression du fichier `.env` de l'historique et remplacement des valeurs codées en dur dans `app/config.py` par des variables d'environnement (`os.getenv`).
* **TruffleHog active verification proof:** démonstration réalisée avec un token GitHub temporaire sans permissions. TruffleHog a détecté le secret avec `Verified: true` dans un dépôt Git local isolé (`demo.env`), puis le token a été révoqué immédiatement (retour à `0 verified`). La révocation passe toujours avant la réécriture d'historique car un secret exposé est considéré compromis dès le push.
* **`.gitleaks.toml` allowlist rationale:** exception limitée au fichier `tests/test_api.py` et à la valeur exacte de la clé Stripe factice utilisée pour les tests unitaires.

---

## 2. SAST — False Positive Requalification (`app/main.py`)
* **Corrections SAST :** requête SQL paramétrée (`?`) pour l'injection SQL, suppression de `shell=True` (liste d'arguments) pour l'injection de commande, et remplacement de `yaml.load()` par `yaml.safe_load()`.
* **Faux positif (`GET /invoices/{invoice_id}/etag`) :** conservation de `hashlib.md5` uniquement pour générer l'ETag HTTP de 32 caractères attendu par le contrat CDN / test unitaire. Aucun usage cryptographique (ni mot de passe, ni signature) ; exception documentée via `# nosemgrep`.
* **Supply chain CI/CD :** actions GitHub pinnées sur des SHA de commits complets + Quality Gate Semgrep `--error` et export SARIF.

---

## 3. SCA — Direct vs. Transitive Dependencies & Reachability
* **Exemple concret du dépôt :** `fastapi` (dépendance directe dans `requirements.txt`) installe `starlette` en dépendance transitive ; `requests` s'appuie sur `urllib3`. La mise à jour de `python-multipart` (`0.0.31`), `urllib3` (`2.8.0`) et `fastapi` (`0.168.1`, qui met à jour `starlette`) supprime les CVEs `HIGH`/`CRITICAL` sans casser `pytest`.
* **Reachability Analysis :** un scanner SCA signale une dépendance vulnérable présente dans l'environnement, mais ne prouve pas que la fonction vulnérable est appelée par le code applicatif. Pour évaluer l'atteignabilité, on vérifie si la méthode vulnérable est importée et atteignable dans le graphe d'appel. Aucune exception `.trivyignore` n'a été nécessaire après mise à jour.

---

## 4. Container Hardening — Before vs. After
| Metric | Initial `Dockerfile` (Vulnerable) | Hardened `Dockerfile` (Multi-Stage / Non-Root) |
| :--- | :---: | :---: |
| **Image Size (MB)** | 1.8 GB (471 MB) | 166 MB (41.4 MB) |
| **Runtime User (`UID`)** | `root (0)` | `nonroot (65532)` |
| **Shell / `curl` / `nc` Present** | Yes | No (Chainguard Distroless) |
| **Trivy `HIGH` / `CRITICAL` CVEs** | 183 (168 OS + 15 Python) | 0 OS / 0 Python |

---

## 5. Automated Risk Triage — Real Trivy Export vs. Enriched Mock Dataset
* **Raw Trivy output vs. P0–P4 Risk Matrix:** un scanner brut comme Trivy fournit les CVEs et le score CVSS, mais pas l'exposition de l'actif (Internet vs interne), le statut CISA KEV ni la *Reachability*. Dans le jeu mock enrichi, une CVE CVSS 9.8/10.0 marquée `UNREACHABLE` obtient un score de 0 et passe en `P4` (clôturée), alors qu'une faille CISA KEV sur une API publique monte en `P0` (< 24h). Sur l'export Trivy brut, sans cet enrichissement, les alertes ont `NO_KNOWN_EXPLOIT` par défaut et se concentrent en `P2`/`P3`.
