# 01 — Project Scope Statement & Authorization Boundaries

## 1. Project Identification

**Project Title:** KiliPay Cloud Security Monitoring & Incident Response Pipeline

**Organization:** KiliPay Cloud (Simulated)

**Industry:** B2B Payment Processing and Settlement SaaS

**Project Classification:** Cybersecurity Monitoring and Incident Response Capstone

**Project Environment:** Controlled Simulation

## 2. Organization Background

KiliPay Cloud is a simulated Business-to-Business (B2B) payment and settlement SaaS platform that provides payment processing, billing and financial transaction management services to business customers.

The organization operates several critical infrastructure components responsible for authentication, payment processing, ledger management and privileged administration.

Due to the sensitivity of its operations, KiliPay Cloud requires consistent monitoring of authentication events, system activity and user behavior to identify suspicious patterns and support timely security investigations.

## 3. Primary Stakeholder

**Primary Stakeholder:** Head of Security Operations (SOC Lead)

**Secondary Stakeholders:**
- Security Operations Center (SOC) Analysts
- Platform Engineering Team
- Incident Response Reviewers

The SOC Lead uses prioritized alerts, correlated event timelines and incident reports to determine which security events require investigation, containment recommendations or detection-rule refinement.

## 4. Project Objective

The objective is to design and implement a reproducible, Python-based security monitoring and incident response pipeline capable of:

- Ingesting simulated authentication, system and user activity logs.
- Validating and normalizing collected log records.
- Identifying suspicious activity through configurable detection rules.
- Correlating related security events.
- Generating structured security alerts.
- Classifying findings according to severity and potential business impact.
- Mapping relevant detection scenarios to MITRE ATT&CK.
- Supporting incident investigation and evidence documentation.
- Evaluating remediation effectiveness through before-and-after testing.
- Producing a structured security incident report.

## 5. Infrastructure and Assets in Scope

The simulated environment includes the following infrastructure assets:

| Asset ID | Asset Name | Description | Criticality |
|---|---|---|---|
| AST-001 | AUTH-GW-01 | Identity and SSH/SSO authentication gateway | Critical |
| AST-002 | PAY-CORE-01 | Primary payment processing host | Critical |
| AST-003 | PAY-CORE-02 | Ledger application host | Critical |
| AST-004 | ADM-JUMP-01 | Privileged administrative bastion host | Critical |
| AST-005 | WORK-POOL-01 | Employee activity and endpoint telemetry source | Medium |

## 6. Data Sources

The project will use synthetic datasets representing:

- Authentication events, including successful and failed login attempts.
- System events, including service and administrative activity.
- User activity, including privileged operations and application access.

All datasets will use fictional usernames, simulated hostnames and documentation-safe IP addresses.

## 7. Scope Boundaries

### In Scope
- Synthetic log generation and collection.
- CSV and JSON log processing.
- Python-based detection and event correlation.
- Alert generation and severity classification.
- Risk assessment and incident investigation.
- MITRE ATT&CK technique mapping.
- Simulated remediation and validation.
- Security reporting and evidence preservation.
- Automated testing and reproducibility.

### Out of Scope
- Monitoring real production infrastructure.
- Accessing real cloud accounts or payment systems.
- Collecting actual customer or employee information.
- Active scanning or exploitation of external systems.
- Modifying real user accounts or infrastructure.
- Executing automated containment against live systems.
- Processing real financial transactions.

## 8. Operating Baseline

The simulated organization's normal business hours are defined as:

**Monday–Friday, 08:00–18:00 (UTC).**

Activity outside this window will initially receive a low-severity classification unless additional indicators justify a higher risk assessment.

All timestamps will be normalized to ISO 8601 UTC format for consistent event correlation.

## 9. Technical Environment

| Component | Technology |
|---|---|
| Programming Language | Python |
| Development Environment | PyCharm |
| Secondary Editor | Visual Studio Code |
| Log Formats | CSV and JSON |
| Data Analysis | Pandas, where appropriate |
| Testing Framework | Pytest |
| Threat Classification | MITRE ATT&CK |
| Version Control | Git |
| Evidence Format | Screenshots, test results and SHA-256 hashes |

## 10. Acceptance Criteria

The project will be evaluated against the following measurable targets:

| Metric | Acceptance Target |
|---|---|
| Seeded scenario detection | 100% |
| Alert severity classification accuracy | At least 90% |
| Valid log parsing rate | At least 95% |
| Malformed input handling | Zero unhandled crashes |
| Reproducibility | Successful execution using documented instructions |
| Evidence integrity | Source dataset hashes recorded and verifiable |
| Remediation validation | Before-and-after results documented |

These are target values to be evaluated through controlled testing, not assumed outcomes.

## 11. Authorization and Responsible Use

This project is conducted exclusively for educational and portfolio purposes.

All activities are restricted to the simulated KiliPay Cloud environment.

No real production systems, external targets, customer records, employee credentials or confidential business information will be accessed or modified.

Synthetic datasets will be used throughout implementation, testing and demonstration.

## 12. Project Success Definition

The project will be considered successful when the monitoring pipeline can process its designated synthetic datasets, identify all deliberately seeded detection scenarios, generate appropriately prioritized alerts, support incident investigation and produce reproducible evidence of remediation validation.

The final submission must include organized technical documentation, source code, test results, a risk register, remediation recommendations and a comprehensive incident report.