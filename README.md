# HostScan: Enterprise-Grade Local Security Auditor

**HostScan** is a professional-grade, local security auditing platform designed to provide deep visibility into your Linux system's security posture. It bridges the gap between lightweight scripts and massive commercial enterprise scanners by providing local audit depth, actionable AI-driven remediation, and professional reporting.

## What it does
HostScan performs a comprehensive security assessment on your local machine, identifying misconfigurations, potential vulnerabilities, and compliance gaps. It provides:

*   **Deep Auditing:** Covers authentication, boot security, kernel hardening, storage mount options, and logging integrity (inspired by industry-standard auditing tools).
*   **Vulnerability Detection:** Maps installed software packages against known vulnerabilities using NVD (National Vulnerability Database) and OSV (Open Source Vulnerability) databases.
*   **Configuration Drift Detection:** Establishes a "Golden Baseline" and flags unauthorized configuration changes in subsequent audits.
*   **Intelligent Remediation:** Integrates with Gemini AI to provide contextual, step-by-step fix instructions for every vulnerability discovered.
*   **Professional Reporting:** Generates audit-ready reports in PDF, SARIF (CI/CD), and CSV formats.

## How it does it
HostScan utilizes a highly efficient, asynchronous architecture:

1.  **Orchestration Engine:** Built on **FastAPI**, the engine runs a suite of modular scanner plugins (e.g., Auth, Storage, Network).
2.  **Asynchronous Processing:** Scans are executed in the background using **FastAPI BackgroundTasks**, ensuring the dashboard remains responsive even during intensive audits.
3.  **Relational Persistence:** Scan results and findings are stored in a high-performance **SQLite database** using **SQLAlchemy**, allowing for historical tracking, remediation status management, and complex querying.
4.  **Security Intelligence:**
    *   **NVD/OSV API Client:** Secure, rate-limited integration to fetch real-time vulnerability data.
    *   **Gemini AI Helper:** Context-aware assistant that analyzes security findings and generates tailored remediation guides.
5.  **Extensible CLI & API:** A unified interface provides both a feature-rich Web Dashboard (for manual auditing) and a standard CLI (for automated Cron/CI/CD pipelines).
