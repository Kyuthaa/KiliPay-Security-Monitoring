# 05 — Security Detection Rules & MITRE ATT&CK Mapping

## 1. Introduction

This document defines the initial security detection catalogue for the KiliPay Cloud Security Monitoring & Incident Response Pipeline.

The detection catalogue translates the security risks identified in the risk register into structured monitoring requirements.

Each detection rule defines:

- Detection objective.
- Associated infrastructure assets.
- Required log sources.
- Detection conditions.
- Initial severity.
- Investigation recommendations.
- Relevant MITRE ATT&CK mapping, where applicable.
- Validation requirements.

The rules will be implemented in Python and evaluated against controlled synthetic datasets.

## 2. Detection Engineering Approach

The monitoring pipeline will use a rule-based detection approach.

Normalized security events will be evaluated against predefined conditions, thresholds and time windows.

Detection rules will be designed to identify suspicious patterns while considering asset criticality, account context and related events.

The following principles will guide implementation:

1. Detection decisions must be explainable.
2. Each alert must reference supporting events.
3. Detection thresholds must be configurable.
4. Duplicate alerts should be controlled.
5. Legitimate activity should be considered during testing.
6. Detection results must be reproducible.
7. Suspicious activity must not automatically be treated as confirmed compromise.

## 3. Detection Rule Catalogue

### DET-001 — Repeated Authentication Failures

**Objective:**

Identify repeated failed authentication attempts that may indicate password guessing or password spraying activity.

**Affected Asset:**
- AUTH-GW-01
- ADM-JUMP-01
- Other monitored assets where authentication telemetry is available.

**Required Log Sources:**
- Authentication logs.

**Detection Conditions:**

Generate a detection when:

- Five or more failed authentication attempts occur for the same username from the same source IP within five minutes.

Additional suspicious patterns include:

- Repeated failures followed by a successful authentication.
- Multiple usernames receiving failed authentication attempts from a common source IP.

**Initial Severity:** Medium

**Escalation Conditions:**

Escalate to High when repeated failures are followed by a successful authentication or when the affected account has privileged access and supporting suspicious indicators exist.

**MITRE ATT&CK Mapping:**
- T1110 — Brute Force.
- T1110.001 — Password Guessing.
- T1110.003 — Password Spraying, where the observed pattern supports this classification.

**Investigation Recommendations:**
- Review the affected username.
- Examine the source IP.
- Review the authentication timeline.
- Check for successful authentication following repeated failures.
- Determine whether the account has privileged access.

**Validation Requirement:**

The rule must detect deliberately seeded repeated-failure scenarios and distinguish them from normal authentication activity below the configured threshold.

### DET-002 — Suspicious Privileged Account Activity

**Objective:**

Identify unusual or potentially unauthorized activity involving privileged accounts.

**Affected Asset:**
- ADM-JUMP-01
- PAY-CORE-01
- PAY-CORE-02

**Required Log Sources:**
- Authentication logs.
- Administrative activity logs.
- System activity logs.

**Detection Conditions:**

Generate a finding when:

- A privileged account performs activity outside the defined business hours.
- An unexpected privileged account accesses a monitored critical asset.
- Privileged authentication is followed by unusual administrative activity.

**Initial Severity:** High

**Escalation Conditions:**

Increase severity when multiple suspicious indicators are correlated, particularly where activity affects critical infrastructure.

**MITRE ATT&CK Mapping:**
- T1078 — Valid Accounts.
- T1098 — Account Manipulation, where account changes are observed.

**Investigation Recommendations:**
- Identify the privileged account.
- Review the authentication source.
- Examine related administrative events.
- Determine whether the activity matches an approved operational context.
- Document the affected infrastructure.

**Validation Requirement:**

The rule must identify seeded suspicious privileged activity while allowing documented legitimate administrative activity to be distinguished during testing.

### DET-003 — Unauthorized Payment System Configuration Changes

**Objective:**

Identify unexpected configuration or administrative changes affecting the simulated payment-processing environment.

**Affected Asset:**
- PAY-CORE-01

**Required Log Sources:**
- System activity logs.
- Application logs.
- Administrative activity logs.

**Detection Conditions:**

Generate a finding when:

- A configuration-change event occurs on PAY-CORE-01.
- The associated account is privileged or has administrative access.
- The event is unexpected or lacks a corresponding simulated change authorization record.

**Initial Severity:** High

**Escalation Conditions:**

Escalate when the activity is associated with suspicious authentication or other unauthorized administrative events.

**MITRE ATT&CK Mapping:**

Mapping will depend on the actual behavior represented by the event.

T1098 — Account Manipulation may apply when account settings or privileges are modified.

Generic configuration changes will not automatically receive an ATT&CK mapping without sufficient behavioral context.

**Investigation Recommendations:**
- Identify the account responsible.
- Review the configuration-change event.
- Examine related authentication records.
- Check the simulated change authorization record.
- Assess possible operational impact.

**Validation Requirement:**

The rule must identify seeded unauthorized configuration changes and distinguish them from documented authorized changes.

### DET-004 — Suspicious Ledger Modification

**Objective:**

Identify potentially unauthorized modifications affecting simulated financial ledger records.

**Affected Asset:**
- PAY-CORE-02

**Required Log Sources:**
- Application activity logs.
- Administrative activity logs.
- System events.

**Detection Conditions:**

Generate a finding when:

- A ledger modification event is recorded.
- The event is associated with an unauthorized or unexpected account.
- The operation does not match the simulated authorization records.

**Initial Severity:** High

**Escalation Conditions:**

Escalate when suspicious modifications are associated with privileged account misuse or other related suspicious activity.

**MITRE ATT&CK Mapping:**
- T1565.001 — Stored Data Manipulation, where the observed activity represents unauthorized modification of stored ledger data.

**Investigation Recommendations:**
- Identify the associated account.
- Review the modification event.
- Examine the relevant event timeline.
- Check available authorization records.
- Document potential financial record integrity concerns.

**Validation Requirement:**

The rule must identify seeded unauthorized ledger modification events while distinguishing approved simulated operations.

### DET-005 — Suspicious Employee Endpoint Activity

**Objective:**

Identify unusual user or endpoint activity that may indicate account misuse or potential endpoint compromise.

**Affected Asset:**
- WORK-POOL-01

**Required Log Sources:**
- User activity logs.
- Authentication logs.
- Endpoint telemetry.

**Detection Conditions:**

Generate a finding when:

- An employee account performs unusual access activity.
- A user accesses an unexpected administrative resource.
- Multiple suspicious user activity indicators occur within a defined time window.

**Initial Severity:** Medium

**Escalation Conditions:**

Escalate when suspicious endpoint activity is correlated with unauthorized authentication or access to critical infrastructure.

**MITRE ATT&CK Mapping:**

ATT&CK mapping will depend on the observed behavior. T1078 — Valid Accounts may apply where suspicious use of a legitimate account is supported by evidence.

**Investigation Recommendations:**
- Identify the associated user.
- Review endpoint activity.
- Examine related authentication records.
- Identify affected resources.
- Determine whether additional investigation is necessary.

**Validation Requirement:**

The rule must identify seeded suspicious endpoint activity without treating all unusual employee behavior as malicious.

### DET-006 — Security Telemetry Integrity and Visibility Gaps

**Objective:**

Identify conditions that reduce the reliability or completeness of security monitoring data.

**Affected Assets:**
- All monitored assets.

**Required Log Sources:**
- Authentication logs.
- System logs.
- User activity logs.

**Detection Conditions:**

Generate a monitoring finding when:

- Required log fields are missing.
- Event timestamps are invalid.
- Event identifiers are duplicated unexpectedly.
- A required log source is unavailable or produces incomplete data.
- Source dataset integrity verification fails.

**Initial Severity:** Medium

**Escalation Conditions:**

Increase priority when missing telemetry affects a critical asset or prevents investigation of an otherwise significant security event.

**MITRE ATT&CK Mapping:**

No ATT&CK technique will be assigned automatically.

A monitoring gap does not by itself establish adversary activity. Additional evidence would be required to classify deliberate defense evasion or log tampering.

**Investigation Recommendations:**
- Identify the affected data source.
- Record the validation failure.
- Determine which fields or records are affected.
- Check source dataset integrity.
- Document the monitoring visibility gap.

**Validation Requirement:**

The system must correctly identify malformed records, invalid timestamps and unexpected source-data changes without terminating the entire processing workflow.

### DET-007 — Detection Quality and False-Positive Monitoring

**Objective:**

Evaluate the quality and reliability of generated alerts.

Unlike the preceding rules, DET-007 is a detection-quality control rather than a direct adversary-behavior detection rule.

**Affected Component:**
- Security Monitoring Pipeline.

**Required Data:**
- Generated alerts.
- Expected test outcomes.
- Known benign events.
- Detection test results.

**Evaluation Conditions:**

Evaluate:

- Alerts generated from seeded suspicious events.
- Alerts generated from known benign activity.
- Duplicate alerts.
- Incorrect severity assignments.
- Missed detection scenarios.

**Initial Priority:** Medium

**Investigation Recommendations:**
- Review detection thresholds.
- Identify rules producing excessive false positives.
- Investigate missed detections.
- Examine severity classification decisions.
- Document required rule adjustments.

**MITRE ATT&CK Mapping:**

Not applicable. This is an internal monitoring-quality control.

**Validation Requirement:**

Detection quality must be evaluated using known expected outcomes and documented test results.

## 4. Detection Threshold Configuration

Initial detection thresholds will be maintained as configurable project settings.

| Parameter | Initial Value | Purpose |
|---|---:|---|
| Failed login threshold | 5 | Repeated failures |
| Authentication window | 5 minutes | Time window for failure analysis |
| Multiple account threshold | 3 accounts | Potential password spraying indicator |
| Multiple account window | 10 minutes | Time window for account analysis |
| Business start | 08:00 UTC | Normal operating hours |
| Business end | 18:00 UTC | Normal operating hours |

These values are experimental starting points for synthetic testing.

They will be reviewed and adjusted based on validation results.

## 5. Alert Severity Classification

The detection engine will initially use four severity levels.

| Severity | General Criteria |
|---|---|
| Critical | Strong evidence of potentially severe activity affecting critical infrastructure |
| High | Significant suspicious activity requiring prompt investigation |
| Medium | Suspicious or anomalous activity requiring analyst review |
| Low | Limited indicators requiring routine review |

Severity classification will consider:

- Detection rule.
- Asset criticality.
- Account privileges.
- Event relationships.
- Supporting evidence.
- Potential business impact.

A single low-confidence indicator must not automatically produce a Critical alert.

## 6. MITRE ATT&CK Mapping Summary

| Detection ID | Relevant Technique | Technique ID |
|---|---|---|
| DET-001 | Brute Force | T1110 |
| DET-002 | Valid Accounts | T1078 |
| DET-003 | Account Manipulation, where applicable | T1098 |
| DET-004 | Stored Data Manipulation | T1565.001 |
| DET-005 | Valid Accounts, where applicable | T1078 |
| DET-006 | No automatic mapping | N/A |
| DET-007 | No automatic mapping | N/A |

Mappings will be reviewed against the observed event behavior before inclusion in final incident reports.

## 7. Detection-to-Risk Traceability

| Detection ID | Associated Risk |
|---|---|
| DET-001 | R-001 |
| DET-002 | R-002 |
| DET-003 | R-003 |
| DET-004 | R-004 |
| DET-005 | R-005 |
| DET-006 | R-006 |
| DET-007 | R-007 |

This relationship ensures that detection development remains connected to the original risk assessment.

## 8. Testing and Validation Strategy

Each detection rule will be evaluated using controlled synthetic datasets.

Testing will include:

- Positive test cases containing deliberately seeded suspicious activity.
- Negative test cases containing legitimate activity.
- Boundary conditions around configured thresholds.
- Missing or malformed log records.
- Duplicate event records.
- Events outside chronological order.
- Multiple correlated event sources.

Expected outcomes will be documented before execution.

Actual results will be compared with expected results to establish detection quality.

## 9. Detection Limitations

The initial detection engine uses predefined rules and synthetic log data.

It will not provide behavioral analytics based on machine learning, real-time threat intelligence enrichment or enterprise-scale SIEM capabilities.

Detection effectiveness will depend on the completeness of available telemetry and the quality of the configured rules.

An alert indicates activity requiring assessment; it does not independently establish that an incident has occurred.

## 10. Conclusion

The detection catalogue establishes the monitoring logic required to identify suspicious activity across the simulated KiliPay Cloud infrastructure.

By linking detection rules to identified risks, asset criticality and MITRE ATT&CK techniques where appropriate, the project provides a traceable foundation for alert generation and incident investigation.

These specifications will guide the Python implementation and subsequent detection validation activities.