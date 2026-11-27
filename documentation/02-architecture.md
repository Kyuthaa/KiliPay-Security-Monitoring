# 02 — System Architecture & Data Flow

## 1. Introduction

This document defines the technical architecture, operational workflow and data flow of the KiliPay Cloud Security Monitoring & Incident Response Pipeline.

The solution is designed as a modular, Python-based SIEM-style monitoring system operating within a controlled simulation environment.

Its primary responsibility is to process synthetic security logs, identify suspicious activity, generate prioritized alerts and support incident investigation and remediation validation.

The architecture emphasizes modularity, data integrity, reproducibility, input validation and traceable security decisions.

## 2. Architecture Overview

The monitoring pipeline consists of the following logical components:

1. Log Sources and Data Collection
2. Log Ingestion
3. Parsing and Validation
4. Data Normalization
5. Detection Engine
6. Event Correlation Engine
7. Alert Management
8. Incident Investigation
9. Remediation Validation
10. Reporting and Evidence Management

Each component performs a defined responsibility and passes structured information to the next stage.

## 3. Simulated Infrastructure and Log Sources

The environment consists of five simulated infrastructure assets.

| Asset ID | Hostname | Function | Expected Telemetry |
|---|---|---|---|
| AST-001 | AUTH-GW-01 | Identity and authentication gateway | Authentication events |
| AST-002 | PAY-CORE-01 | Primary payment processing | Application and system events |
| AST-003 | PAY-CORE-02 | Ledger application | Application and system events |
| AST-004 | ADM-JUMP-01 | Privileged administrative access | Authentication and administrative events |
| AST-005 | WORK-POOL-01 | Employee activity and endpoint telemetry | User and endpoint activity |

The datasets will be generated specifically for this project.

No real production telemetry or confidential organizational information will be collected.

## 4. Log Ingestion

The ingestion component is responsible for loading security event records from designated input files.

Supported input formats:

- CSV (Comma-Separated Values)
- JSON (JavaScript Object Notation)

The ingestion component will identify the source dataset, read the records and pass them to the parsing and validation stage.

Input files will be maintained separately from processed data and generated security outputs.

## 5. Parsing and Validation

The parsing and validation component ensures that incoming records conform to the expected data structure.

Responsibilities include:

- Checking required fields.
- Validating event identifiers.
- Checking timestamp formats.
- Validating event categories.
- Checking hostname and username fields.
- Identifying missing or malformed values.
- Handling unsupported or invalid records.
- Recording rejected records for review.

Invalid records must not silently enter the detection pipeline.

Where possible, processing should continue for valid records while invalid records are recorded with a corresponding rejection reason.

## 6. Data Normalization

Normalization converts different input records into a consistent internal event structure.

The standardized event model will include:

| Field | Description |
|---|---|
| event_id | Unique identifier for the event |
| timestamp | Event timestamp in ISO 8601 UTC format |
| hostname | Source infrastructure hostname |
| username | Associated account |
| source_ip | Originating IP address |
| event_type | Authentication, system or user activity |
| action | Specific recorded activity |
| status | Success, failure or applicable event result |
| severity | Initial event classification, where available |

Additional fields may be introduced when required by specific event categories.

Normalization ensures that events from different simulated infrastructure components can be evaluated consistently.

## 7. Detection Engine

The detection engine evaluates normalized events against predefined security detection rules.

Initial detection scenarios include:

- Repeated authentication failures.
- Successful authentication following repeated failures.
- Multiple account authentication attempts from a common source.
- Unusual privileged account activity.
- Authentication outside defined business hours.
- Suspicious administrative operations.

Detection rules will use configurable thresholds and time windows where appropriate.

Each generated finding should include:

- Detection rule identifier.
- Detection name.
- Relevant event references.
- Detection timestamp.
- Affected asset or account.
- Explanation of the suspicious pattern.
- Initial severity classification.

Detection results represent suspicious activity requiring assessment. They do not automatically establish that a security compromise has occurred.

## 8. Event Correlation Engine

The correlation engine evaluates relationships between individual security events.

Correlation criteria may include:

- Shared source IP address.
- Shared username.
- Common hostname.
- Event type.
- Timestamp proximity.
- Related event identifiers.

For example, repeated authentication failures followed by a successful authentication from the same source may be grouped into a single investigative finding.

The correlation engine will produce an event sequence that helps analysts understand the order and relationship of recorded activities.

## 9. Alert Management and Risk Prioritization

The alert management component receives detection and correlation results and converts them into structured security alerts.

The initial severity model contains four levels:

| Severity | Meaning |
|---|---|
| Critical | Potentially severe activity affecting critical infrastructure or privileged access |
| High | Significant suspicious activity requiring prompt investigation |
| Medium | Potentially concerning activity requiring analyst review |
| Low | Anomalous activity with limited initial indicators of risk |

Severity assignment will consider the detection rule, affected asset criticality, available supporting evidence and correlated activity.

Alerts will contain:

- Alert ID.
- Detection rule ID.
- Timestamp.
- Affected hostname.
- Associated username.
- Source IP address, where applicable.
- Severity.
- Description.
- Supporting event references.
- Recommended investigation action.
- MITRE ATT&CK mapping, where applicable.

## 10. Incident Investigation

The incident investigation stage allows a security analyst to examine generated alerts and determine whether they represent meaningful security concerns.

The investigation process includes:

1. Reviewing the generated alert.
2. Identifying associated infrastructure assets.
3. Examining supporting log records.
4. Constructing a chronological event timeline.
5. Assessing potential business impact.
6. Identifying relevant MITRE ATT&CK techniques.
7. Recording findings and investigation limitations.
8. Recommending appropriate remediation.

The investigation must distinguish between observed facts, analytical interpretations and unverified assumptions.

## 11. Remediation and Validation

The remediation component documents recommended corrective actions and evaluates their effectiveness using controlled synthetic datasets.

Examples include:

- Reviewing privileged account access.
- Strengthening authentication policies.
- Introducing simulated account access restrictions.
- Improving monitoring thresholds.
- Reviewing administrative activity.

Validation will involve comparing results from a baseline dataset against a post-remediation test dataset.

The comparison will examine:

- Number of detected events.
- Number of generated alerts.
- Detection accuracy.
- Severity distribution.
- Remaining suspicious activity.
- Any changes in false-positive behavior.

A reduction in alerts alone will not be treated as proof of successful remediation. The original detection scenarios must also be retested to ensure that detection coverage has not been unintentionally weakened.

## 12. Reporting and Evidence Management

The reporting component will produce structured outputs for analyst review and final project submission.

Expected outputs include:

| Output | Purpose |
|---|---|
| alerts.json | Structured security alerts |
| incidents.csv | Incident and investigation records |
| test_results/ | Automated testing results |
| validation/ | Remediation validation evidence |
| screenshots/ | Visual implementation evidence |
| integrity/ | Dataset hash records |

The final incident report will summarize the investigation, affected assets, supporting evidence, severity, business impact, remediation recommendations and validation results.

## 13. Data Flow

The operational sequence is defined as follows:

1. Synthetic log datasets are generated and stored in the designated raw data directory.
2. The ingestion component loads the selected datasets.
3. The parser and validator inspect the records.
4. Valid records are normalized into a common event structure.
5. The detection engine evaluates the normalized events.
6. The correlation engine identifies relationships between relevant events.
7. The alert manager generates and prioritizes security alerts.
8. The analyst investigates selected alerts.
9. Remediation actions are documented and tested using controlled datasets.
10. Results are exported into structured outputs and supporting reports.

## 14. Error Handling and Operational Constraints

The pipeline must account for the following conditions:

- Missing required fields.
- Invalid timestamps.
- Unsupported event types.
- Empty datasets.
- Duplicate event identifiers.
- Malformed CSV or JSON files.
- Unrecognized hostnames.
- Unexpected data values.
- Events arriving out of chronological order.

Errors should be recorded clearly and should not silently corrupt the processing results.

The system will prioritize traceability and controlled failure handling over silently accepting invalid data.

## 15. Data Integrity and Evidence Controls

The project will apply basic evidence integrity controls.

These include:

- Preserving original synthetic log datasets.
- Recording SHA-256 hashes of source datasets.
- Separating original records from processed outputs.
- Maintaining execution and testing records.
- Documenting modifications to test datasets.
- Retaining relevant evidence of detection and validation results.

Hash verification will be used to identify unexpected changes to source datasets.

## 16. Architectural Limitations

The initial implementation will operate on locally stored synthetic datasets.

It will not provide continuous monitoring of live infrastructure, enterprise-scale log ingestion, distributed processing or production-grade alert delivery.

Detection quality will depend on the quality and coverage of the synthetic datasets and the assumptions defined by the detection rules.

These limitations will be documented in the final report, together with realistic future improvements.

## 17. Future Improvements

Potential improvements include:

- Integration with a SIEM platform such as Wazuh.
- Continuous log ingestion.
- A graphical security monitoring dashboard.
- Expanded authentication and application event coverage.
- More advanced event correlation.
- Detection-rule tuning and performance measurement.
- Role-based access control for monitoring interfaces.
- Scalable log storage and processing.

## 18. Conclusion

The proposed architecture establishes a modular and reproducible foundation for security monitoring and incident response at KiliPay Cloud.

By separating ingestion, validation, detection, correlation, alert management, investigation and reporting, the solution provides a structured workflow that supports traceable security decisions and measurable validation.

The architecture will guide the implementation and testing activities throughout the remainder of the project.