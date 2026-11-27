# 04 — Security Risk Register & Risk Assessment

## 1. Introduction

This document establishes the security risk register for the simulated KiliPay Cloud environment.

Its purpose is to identify potential security threats, assess their likelihood and business impact, prioritize remediation activities and establish appropriate security controls.

The assessment focuses on the five infrastructure assets identified in the asset inventory:

- AUTH-GW-01
- PAY-CORE-01
- PAY-CORE-02
- ADM-JUMP-01
- WORK-POOL-01

The risk register will guide detection-rule development, alert prioritization, incident investigation and remediation validation.

All risks are hypothetical assessment scenarios designed for the educational simulation.

## 2. Risk Assessment Methodology

The project uses a qualitative 5×5 risk assessment model.

Risk scores are calculated by multiplying the likelihood rating by the impact rating.

**Risk Score = Likelihood × Impact**

### 2.1 Likelihood Scale

| Score | Rating | Description |
|---|---|---|
| 1 | Rare | Highly unlikely to occur |
| 2 | Unlikely | Could occur but is not expected |
| 3 | Possible | Could reasonably occur |
| 4 | Likely | Expected to occur in some circumstances |
| 5 | Almost Certain | Expected to occur frequently |

### 2.2 Impact Scale

| Score | Rating | Description |
|---|---|---|
| 1 | Insignificant | Minimal operational impact |
| 2 | Minor | Limited disruption |
| 3 | Moderate | Noticeable business impact |
| 4 | Major | Significant operational impact |
| 5 | Severe | Critical operational disruption or integrity impact |

### 2.3 Risk Classification

| Risk Score | Classification | Priority |
|---|---|---|
| 1–4 | Low | Routine monitoring |
| 5–9 | Medium | Planned corrective action |
| 10–16 | High | Priority remediation |
| 17–25 | Critical | Immediate management attention |

These thresholds are defined specifically for this project.

## 3. Identified Security Risks

### R-001 — Repeated Authentication Failures

**Affected Asset:** AUTH-GW-01

**Risk Category:** Authentication and Access Control

**Threat Scenario:**

Repeated failed authentication attempts may indicate unauthorized access attempts against employee or administrative accounts.

**Potential Vulnerability:**

Insufficient authentication monitoring, weak access controls or inadequate login attempt detection.

**Potential Business Impact:**

Unauthorized access could expose organizational resources, compromise accounts or provide an entry point into critical infrastructure.

**Likelihood:** 4 — Likely

**Impact:** 4 — Major

**Inherent Risk Score:** 16 — High

**Recommended Controls:**
- Implement repeated authentication failure detection.
- Monitor authentication activity by source IP and username.
- Introduce appropriate account protection policies.
- Correlate repeated failures with subsequent successful logins.
- Review suspicious authentication patterns.

**Residual Risk Estimate:** Medium, subject to successful implementation and validation of the recommended controls.

**Detection Reference:** DET-001

### R-002 — Privileged Account Misuse

**Affected Asset:** ADM-JUMP-01

**Risk Category:** Privileged Access Management

**Threat Scenario:**

Unauthorized use or compromise of a privileged account could provide access to critical infrastructure.

**Potential Vulnerability:**

Insufficient monitoring of privileged sessions, excessive privileges or inadequate administrative access controls.

**Potential Business Impact:**

Unauthorized infrastructure access, configuration changes and potential compromise of critical services.

**Likelihood:** 4 — Likely

**Impact:** 5 — Severe

**Inherent Risk Score:** 20 — Critical

**Recommended Controls:**
- Monitor privileged authentication events.
- Review administrative account activity.
- Apply least-privilege access principles.
- Require appropriate authentication protections.
- Correlate administrative access with subsequent system events.

**Residual Risk Estimate:** High, pending implementation and validation of privileged access controls.

**Detection Reference:** DET-002

### R-003 — Unauthorized Payment Processing System Changes

**Affected Asset:** PAY-CORE-01

**Risk Category:** System Integrity and Availability

**Threat Scenario:**

Unauthorized administrative or configuration changes could affect the reliability and availability of the simulated payment-processing environment.

**Potential Vulnerability:**

Insufficient monitoring of administrative operations and configuration changes.

**Potential Business Impact:**

Payment-processing disruption, operational instability or unauthorized modification of application behavior.

**Likelihood:** 3 — Possible

**Impact:** 5 — Severe

**Inherent Risk Score:** 15 — High

**Recommended Controls:**
- Monitor privileged system operations.
- Record configuration-change events.
- Review unexpected service changes.
- Correlate administrative authentication with system activity.
- Maintain appropriate configuration change records.

**Residual Risk Estimate:** Medium, subject to effective monitoring and change-control validation.

**Detection Reference:** DET-003

### R-004 — Unauthorized Ledger Modification

**Affected Asset:** PAY-CORE-02

**Risk Category:** Financial Data Integrity

**Threat Scenario:**

Unauthorized access or modification of simulated ledger records could affect the integrity and reliability of financial information.

**Potential Vulnerability:**

Insufficient monitoring of privileged application activity and ledger-related administrative operations.

**Potential Business Impact:**

Inaccurate financial records, settlement discrepancies and loss of confidence in financial reporting.

**Likelihood:** 3 — Possible

**Impact:** 5 — Severe

**Inherent Risk Score:** 15 — High

**Recommended Controls:**
- Monitor privileged application activity.
- Record relevant administrative changes.
- Review unexpected ledger-related operations.
- Maintain appropriate audit trails.
- Restrict administrative access according to business requirements.

**Residual Risk Estimate:** Medium, subject to implementation and validation of the recommended controls.

**Detection Reference:** DET-004

### R-005 — Employee Endpoint Compromise

**Affected Asset:** WORK-POOL-01

**Risk Category:** Endpoint and User Security

**Threat Scenario:**

Suspicious activity originating from an employee endpoint could indicate account misuse or a potentially compromised workstation.

**Potential Vulnerability:**

Insufficient endpoint visibility, weak authentication practices or inadequate monitoring of user activity.

**Potential Business Impact:**

Unauthorized access to organizational resources and potential exposure of internal systems.

**Likelihood:** 3 — Possible

**Impact:** 3 — Moderate

**Inherent Risk Score:** 9 — Medium

**Recommended Controls:**
- Monitor endpoint and user activity.
- Correlate endpoint events with authentication records.
- Review unusual account access.
- Apply appropriate endpoint security controls.
- Investigate suspicious user activity.

**Residual Risk Estimate:** Low to Medium, subject to successful control implementation.

**Detection Reference:** DET-005

### R-006 — Insufficient Security Logging and Evidence Integrity

**Affected Assets:** All monitored assets

**Risk Category:** Security Monitoring and Data Integrity

**Threat Scenario:**

Incomplete, malformed, missing or unexpectedly modified log records could reduce the effectiveness of security monitoring and incident investigation.

**Potential Vulnerability:**

Insufficient log validation, inconsistent timestamps, missing event identifiers or inadequate evidence-handling procedures.

**Potential Business Impact:**

Missed security events, unreliable investigations and reduced confidence in incident findings.

**Likelihood:** 3 — Possible

**Impact:** 4 — Major

**Inherent Risk Score:** 12 — High

**Recommended Controls:**
- Implement structured log validation.
- Normalize timestamps.
- Preserve original datasets.
- Record SHA-256 dataset hashes.
- Document rejected records.
- Maintain separate raw and processed data directories.

**Residual Risk Estimate:** Low to Medium, subject to successful validation and integrity checks.

**Detection Reference:** DET-006

### R-007 — Excessive False-Positive Alerts

**Affected Assets:** Monitoring Pipeline

**Risk Category:** Detection Quality and Operational Efficiency

**Threat Scenario:**

Poorly tuned detection rules may generate excessive alerts from legitimate user and system activity.

**Potential Vulnerability:**

Static thresholds, insufficient event correlation or failure to consider asset and account context.

**Potential Business Impact:**

Alert fatigue, wasted analyst time and delayed investigation of meaningful security events.

**Likelihood:** 4 — Likely

**Impact:** 3 — Moderate

**Inherent Risk Score:** 12 — High

**Recommended Controls:**
- Tune detection thresholds.
- Introduce event correlation.
- Consider asset criticality.
- Test detection rules against normal activity.
- Measure false-positive behavior.
- Review detection performance regularly.

**Residual Risk Estimate:** Medium, subject to testing and rule refinement.

**Detection Reference:** DET-007

## 4. Consolidated Risk Register

| Risk ID | Risk Description | Asset | Likelihood | Impact | Score | Rating |
|---|---|---|---:|---:|---:|---|
| R-001 | Repeated authentication failures | AUTH-GW-01 | 4 | 4 | 16 | High |
| R-002 | Privileged account misuse | ADM-JUMP-01 | 4 | 5 | 20 | Critical |
| R-003 | Unauthorized payment system changes | PAY-CORE-01 | 3 | 5 | 15 | High |
| R-004 | Unauthorized ledger modification | PAY-CORE-02 | 3 | 5 | 15 | High |
| R-005 | Employee endpoint compromise | WORK-POOL-01 | 3 | 3 | 9 | Medium |
| R-006 | Insufficient logging and evidence integrity | All assets | 3 | 4 | 12 | High |
| R-007 | Excessive false-positive alerts | Monitoring pipeline | 4 | 3 | 12 | High |

## 5. Risk Prioritization

The highest-priority risk identified is R-002, concerning privileged account misuse on ADM-JUMP-01.

Its critical classification reflects the potential impact of unauthorized privileged access to the organization's infrastructure.

The following risks also require priority attention:

- R-001: Repeated authentication failures.
- R-003: Unauthorized payment system changes.
- R-004: Unauthorized ledger modification.
- R-006: Insufficient logging and evidence integrity.
- R-007: Excessive false-positive alerts.

R-005 remains relevant but receives a lower initial priority due to its assigned impact and likelihood ratings.

## 6. Risk Treatment Approach

The project will primarily use risk reduction through technical and procedural controls.

Proposed treatments include:

- Improving authentication monitoring.
- Strengthening privileged access oversight.
- Monitoring administrative and application activity.
- Improving log quality and integrity.
- Refining detection rules.
- Validating remediation effectiveness.

The residual risk ratings are preliminary estimates of the expected risk after proposed controls. They are not verified outcomes.

Actual residual risk will be reassessed after implementation and testing.

## 7. Risk Monitoring and Review

The risk register will be reviewed during the following project activities:

1. Detection-rule implementation.
2. Alert generation and investigation.
3. Remediation planning.
4. Before-and-after validation.
5. Final project review.

Changes in detection coverage, evidence quality or remediation effectiveness will be reflected in the final assessment.

## 8. Limitations

This risk assessment is based on a simulated infrastructure environment.

Likelihood and impact ratings represent documented assessment assumptions rather than statistical measurements or findings from a real organization.

The assessment does not establish that any of the identified incidents have occurred.

Production risk assessments would require additional evidence, stakeholder consultation and verification of actual infrastructure controls.

## 9. Conclusion

The risk register identifies seven security risks affecting the simulated KiliPay Cloud environment.

The assessment establishes a consistent approach for prioritizing security concerns, recommending appropriate controls and evaluating remediation effectiveness.

The identified risks will guide the development of detection rules and provide the foundation for subsequent incident investigation and final security reporting.