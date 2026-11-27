# 06 — Security Remediation & Validation Plan

## 1. Introduction

This document establishes the remediation strategy for the security risks and detection scenarios identified within the simulated KiliPay Cloud environment.

The objective is to define practical corrective actions, establish implementation priorities, document expected outcomes and introduce a repeatable validation process.

The remediation process will focus on improving security visibility, reducing exposure to identified risks and demonstrating measurable improvements through before-and-after testing.

All remediation activities will be performed within the simulated project environment.

## 2. Remediation Objectives

The remediation plan has the following objectives:

- Address the highest-priority risks identified in the risk register.
- Improve authentication and privileged access monitoring.
- Strengthen visibility into critical infrastructure activity.
- Improve log quality and evidence integrity.
- Reduce unnecessary security alerts.
- Validate the effectiveness of implemented controls.
- Maintain traceability between risks, detections and corrective actions.

## 3. Remediation Strategy

Remediation activities will be prioritized according to:

1. Business impact.
2. Asset criticality.
3. Risk score.
4. Detection significance.
5. Availability of supporting evidence.

Critical and High risks will receive priority attention.

Remediation recommendations will be evaluated based on their relevance to the simulated infrastructure and the capabilities of the Python monitoring pipeline.

## 4. Remediation Register

### REM-001 — Authentication Monitoring Improvement

**Associated Risk:** R-001

**Affected Asset:** AUTH-GW-01

**Identified Issue:**

Repeated authentication failures may indicate suspicious access attempts.

**Recommended Actions:**
- Implement configurable authentication failure thresholds.
- Monitor authentication activity by username and source IP.
- Correlate repeated failures with subsequent successful logins.
- Record timestamps and associated event identifiers.
- Generate alerts when configured thresholds are exceeded.

**Expected Outcome:**

Improved visibility into suspicious authentication activity and more reliable identification of repeated login failures.

**Validation Method:**

Execute the monitoring pipeline against seeded authentication scenarios and verify that expected alerts are generated.

### REM-002 — Privileged Access Monitoring

**Associated Risk:** R-002

**Affected Asset:** ADM-JUMP-01

**Identified Issue:**

Insufficient visibility into privileged account activity could delay identification of unauthorized access.

**Recommended Actions:**
- Identify privileged account activity in the simulated dataset.
- Monitor administrative authentication events.
- Correlate privileged access with subsequent system activity.
- Flag unusual access outside normal operating hours.
- Include asset criticality in severity assessment.

**Expected Outcome:**

Improved visibility into privileged access and more effective prioritization of suspicious administrative activity.

**Validation Method:**

Introduce controlled privileged activity scenarios and verify that the monitoring engine identifies and prioritizes relevant events.

### REM-003 — Payment System Configuration Monitoring

**Associated Risk:** R-003

**Affected Asset:** PAY-CORE-01

**Identified Issue:**

Unexpected configuration changes may affect application availability and integrity.

**Recommended Actions:**
- Introduce simulated configuration-change events.
- Record the associated account and timestamp.
- Maintain a simulated change authorization reference.
- Flag unexpected changes.
- Correlate configuration events with administrative authentication.

**Expected Outcome:**

Improved visibility into potentially unauthorized system configuration changes.

**Validation Method:**

Compare authorized and unauthorized simulated configuration changes and verify that the engine distinguishes between them.

### REM-004 — Ledger Integrity Monitoring

**Associated Risk:** R-004

**Affected Asset:** PAY-CORE-02

**Identified Issue:**

Unauthorized modifications to ledger records could affect the integrity of financial information.

**Recommended Actions:**
- Introduce simulated ledger modification events.
- Record the responsible account.
- Maintain simulated authorization records.
- Identify unexpected modification activity.
- Preserve associated event evidence.

**Expected Outcome:**

Improved visibility into suspicious ledger-related activity.

**Validation Method:**

Test authorized and unauthorized ledger modification scenarios and verify the resulting detection outcomes.

### REM-005 — Endpoint Activity Monitoring

**Associated Risk:** R-005

**Affected Asset:** WORK-POOL-01

**Identified Issue:**

Insufficient endpoint visibility could make suspicious employee activity difficult to identify.

**Recommended Actions:**
- Include endpoint activity in the monitoring dataset.
- Correlate user activity with authentication events.
- Identify unusual access patterns.
- Record relevant source and account information.
- Prioritize activity involving critical infrastructure.

**Expected Outcome:**

Improved visibility into employee endpoint activity and potential account misuse.

**Validation Method:**

Evaluate the engine against seeded endpoint activity scenarios and known benign events.

### REM-006 — Log Validation and Evidence Integrity

**Associated Risk:** R-006

**Affected Assets:** All monitored assets.

**Identified Issue:**

Incomplete, malformed or unexpectedly modified log records can reduce monitoring reliability.

**Recommended Actions:**
- Validate required log fields.
- Normalize timestamps.
- Identify malformed records.
- Preserve original datasets.
- Generate SHA-256 hashes for source datasets.
- Record validation failures.
- Separate raw and processed log data.

**Expected Outcome:**

Improved data quality, traceability and confidence in generated security findings.

**Validation Method:**

Introduce controlled malformed records and compare source dataset hashes before and after processing.

### REM-007 — Detection Quality Improvement

**Associated Risk:** R-007

**Affected Component:** Security Monitoring Pipeline.

**Identified Issue:**

Poorly tuned detection rules may generate unnecessary alerts or miss relevant suspicious activity.

**Recommended Actions:**
- Test detection rules against benign activity.
- Review configured thresholds.
- Identify duplicate alerts.
- Measure false positives and false negatives.
- Adjust rules where justified by test evidence.
- Maintain detection test results.

**Expected Outcome:**

Improved detection accuracy and more useful alert prioritization.

**Validation Method:**

Compare detection results against a labelled test dataset containing known suspicious and benign events.

## 5. Remediation Priority Matrix

| Remediation ID | Risk | Priority | Implementation Order |
|---|---|---|---:|
| REM-002 | R-002 | Critical | 1 |
| REM-001 | R-001 | High | 2 |
| REM-003 | R-003 | High | 3 |
| REM-004 | R-004 | High | 4 |
| REM-006 | R-006 | High | 5 |
| REM-007 | R-007 | High | 6 |
| REM-005 | R-005 | Medium | 7 |

Implementation order represents the planned project priority. Some controls will be developed together because they share common monitoring components.

## 6. Before-and-After Validation Framework

A key project requirement is demonstrating that remediation activities produce measurable improvements.

The pipeline will use two evaluation stages.

### Stage 1 — Baseline Assessment

Run the monitoring engine against the initial synthetic dataset.

Record:

- Total events processed.
- Valid records.
- Invalid records.
- Alerts generated.
- Expected suspicious scenarios.
- Detected suspicious scenarios.
- False positives.
- False negatives.
- Processing errors.

### Stage 2 — Remediated Assessment

Apply the planned improvements and rerun the monitoring engine against the same controlled test scenarios.

Record the same measurements.

### Comparison

Compare both executions to determine whether:

- Detection coverage improved.
- Invalid records are handled appropriately.
- False positives decreased.
- Suspicious scenarios are detected consistently.
- Evidence integrity is maintained.
- Processing remains reliable.

Results will be based on actual execution evidence rather than assumed improvements.

## 7. Remediation Validation Criteria

A remediation activity will only be considered validated when:

1. The corresponding control has been implemented.
2. A relevant test scenario has been executed.
3. Expected and actual outcomes have been compared.
4. Supporting evidence has been retained.
5. Any remaining limitations have been documented.

A proposed remediation that has not been implemented will remain classified as planned rather than completed.

## 8. Remediation Status Tracking

The project will use the following status classifications:

| Status | Meaning |
|---|---|
| Planned | Remediation identified but not implemented |
| In Progress | Implementation underway |
| Implemented | Control has been introduced |
| Validated | Control has passed its defined validation test |
| Partially Validated | Some expected outcomes achieved, with outstanding limitations |
| Deferred | Remediation postponed with documented justification |

## 9. Limitations

This remediation plan is designed for a simulated security monitoring environment.

It does not represent deployment of controls into a live payment-processing environment.

Actual production remediation would require change approval, operational risk assessment, stakeholder authorization and appropriate testing.

The effectiveness of each proposed control will depend on implementation quality and available telemetry.

## 10. Conclusion

The remediation plan establishes a structured approach for addressing the risks identified in the KiliPay Cloud security assessment.

By connecting identified risks to corrective actions, validation criteria and measurable outcomes, the project provides a traceable method for demonstrating security improvement.

The plan will guide the Python implementation, detection testing, evidence collection and final incident reporting activities.