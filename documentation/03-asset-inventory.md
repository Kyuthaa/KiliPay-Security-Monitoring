# 03 — Asset Inventory & Monitoring Requirements

## 1. Introduction

This document establishes the asset inventory and monitoring requirements for the KiliPay Cloud Security Monitoring & Incident Response Pipeline.

The purpose of the inventory is to identify the simulated infrastructure components within the project scope, document their business importance, establish their monitoring requirements and identify the security risks associated with each asset.

The inventory provides the foundation for detection-rule development, alert prioritization, incident investigation and remediation planning.

All infrastructure components described in this document are fictional and exist exclusively within the project's simulated environment.

## 2. Asset Inventory Overview

KiliPay Cloud's simulated infrastructure consists of five primary assets.

| Asset ID | Hostname | Asset Description | Criticality |
|---|---|---|---|
| AST-001 | AUTH-GW-01 | Identity and SSH/SSO authentication gateway | Critical |
| AST-002 | PAY-CORE-01 | Primary payment processing host | Critical |
| AST-003 | PAY-CORE-02 | Ledger application host | Critical |
| AST-004 | ADM-JUMP-01 | Privileged administrative bastion | Critical |
| AST-005 | WORK-POOL-01 | Employee activity and endpoint telemetry source | Medium |

## 3. Detailed Asset Profiles

### 3.1 AST-001 — AUTH-GW-01

**Asset Name:** Authentication Gateway

**Asset Function:**

AUTH-GW-01 represents the centralized identity and authentication gateway responsible for processing simulated SSH and Single Sign-On (SSO) authentication events.

**Business Importance:**

The authentication gateway is responsible for controlling access to organizational systems. Suspicious authentication activity may indicate attempted unauthorized access or misuse of legitimate accounts.

**Criticality:** Critical

**Expected Log Sources:**
- Successful authentication events.
- Failed authentication attempts.
- Invalid username attempts.
- Account access activity.
- Authentication service events.

**Monitoring Requirements:**
- Detect repeated failed authentication attempts.
- Identify successful authentication following suspicious failures.
- Identify unusual authentication times.
- Detect authentication attempts targeting multiple accounts.
- Correlate authentication activity with other infrastructure events.

**Associated Risks:**
- Unauthorized account access.
- Credential misuse.
- Authentication service disruption.
- Compromise of privileged or employee accounts.

### 3.2 AST-002 — PAY-CORE-01

**Asset Name:** Primary Payment Processing Host

**Asset Function:**

PAY-CORE-01 represents the primary application host responsible for simulated payment-processing operations.

**Business Importance:**

The payment-processing environment supports core business operations. Unauthorized administrative activity or service disruption could affect the availability and integrity of payment-processing services.

**Criticality:** Critical

**Expected Log Sources:**
- Application access events.
- System service events.
- Administrative actions.
- Authentication events.
- Application error events.

**Monitoring Requirements:**
- Identify unusual administrative access.
- Monitor service availability events.
- Detect unauthorized configuration-change indicators.
- Identify suspicious application activity.
- Correlate privileged access with subsequent system events.

**Associated Risks:**
- Unauthorized application access.
- Service disruption.
- Unauthorized configuration changes.
- Potential compromise of payment-processing operations.

### 3.3 AST-003 — PAY-CORE-02

**Asset Name:** Ledger Application Host

**Asset Function:**

PAY-CORE-02 represents the simulated ledger application responsible for maintaining financial transaction and settlement records.

**Business Importance:**

The ledger application supports the integrity and availability of financial records. Unauthorized changes or service interruptions could affect the accuracy and reliability of business operations.

**Criticality:** Critical

**Expected Log Sources:**
- Application activity.
- Administrative access events.
- System service events.
- Configuration-change events.
- Application error events.

**Monitoring Requirements:**
- Monitor privileged access.
- Identify unusual application activity.
- Detect unexpected configuration changes.
- Monitor application service failures.
- Correlate administrative activity with subsequent application events.

**Associated Risks:**
- Unauthorized modification of ledger records.
- Application service disruption.
- Privileged account misuse.
- Potential compromise of financial record integrity.

### 3.4 AST-004 — ADM-JUMP-01

**Asset Name:** Privileged Administrative Bastion

**Asset Function:**

ADM-JUMP-01 represents a controlled administrative access point used by authorized personnel to access sensitive infrastructure components.

**Business Importance:**

The bastion host provides an administrative access boundary between authorized personnel and critical infrastructure.

Because it represents privileged access, suspicious activity on this asset requires particular attention.

**Criticality:** Critical

**Expected Log Sources:**
- Administrator authentication events.
- Failed privileged login attempts.
- Administrative session events.
- Privilege-related activity.
- Configuration-change events.

**Monitoring Requirements:**
- Identify repeated failed administrator authentication attempts.
- Monitor privileged account activity.
- Identify unusual administrative access times.
- Detect unexpected administrative operations.
- Correlate bastion activity with events on payment-processing hosts.

**Associated Risks:**
- Privileged account compromise.
- Unauthorized infrastructure access.
- Administrative misuse.
- Potential lateral movement into critical systems.

### 3.5 AST-005 — WORK-POOL-01

**Asset Name:** Employee Activity and Endpoint Telemetry Source

**Asset Function:**

WORK-POOL-01 represents the organization's employee workstation environment and provides simulated endpoint and user activity telemetry.

**Business Importance:**

Employee endpoints are potential sources of suspicious activity and may provide useful context during security investigations.

**Criticality:** Medium

**Expected Log Sources:**
- Employee authentication events.
- User activity records.
- Endpoint security events.
- Application access events.
- System activity records.

**Monitoring Requirements:**
- Identify unusual employee authentication activity.
- Monitor suspicious user activity.
- Identify repeated authentication failures.
- Correlate employee activity with authentication gateway events.
- Identify unusual access to administrative resources.

**Associated Risks:**
- Unauthorized employee account access.
- Endpoint compromise.
- Misuse of legitimate accounts.
- Suspicious access to organizational resources.

## 4. Asset Criticality Assessment

Asset criticality is determined by considering the potential impact of compromise, service disruption or unauthorized modification.

| Criticality | Definition | Monitoring Priority |
|---|---|---|
| Critical | Failure or compromise could significantly affect core business operations, privileged access or financial data integrity | Highest |
| High | Failure or compromise could significantly affect supporting business services or operational security | High |
| Medium | Failure or compromise could affect employee operations or supporting services | Moderate |
| Low | Limited operational impact | Routine |

Criticality represents business importance rather than the severity of an individual security event.

An event affecting a critical asset will receive additional investigative attention, but severity must still be determined using supporting evidence and contextual risk.

## 5. Monitoring Requirements Matrix

| Asset | Authentication | System Events | User Activity | Privileged Activity |
|---|---|---|---|---|
| AUTH-GW-01 | Yes | Yes | Yes | Yes |
| PAY-CORE-01 | Yes | Yes | Yes | Yes |
| PAY-CORE-02 | Yes | Yes | Yes | Yes |
| ADM-JUMP-01 | Yes | Yes | Yes | Yes |
| WORK-POOL-01 | Yes | Yes | Yes | Where applicable |

The monitoring matrix represents the intended telemetry coverage for the simulated environment. It does not imply that every asset generates every event category in the final dataset.

## 6. Business Hours and Monitoring Baseline

The simulated organization's normal operating hours are:

- Working days: Monday to Friday.
- Start time: 08:00 UTC.
- End time: 18:00 UTC.

Events outside this period will be evaluated against the established detection rules.

An after-hours event will not automatically be considered malicious.

Its severity will depend on the asset, account privileges, event type and supporting indicators.

## 7. Asset-to-Risk Relationships

The following initial relationships will guide risk assessment:

| Asset | Potential Security Risk | Business Impact |
|---|---|---|
| AUTH-GW-01 | Unauthorized authentication | Unauthorized access to organizational systems |
| PAY-CORE-01 | Unauthorized administrative activity | Payment-processing disruption |
| PAY-CORE-02 | Unauthorized ledger modification | Financial record integrity concerns |
| ADM-JUMP-01 | Privileged account misuse | Unauthorized access to critical infrastructure |
| WORK-POOL-01 | Endpoint or account compromise | Potential unauthorized access to organizational resources |

These relationships will be expanded in the formal risk register.

## 8. Monitoring and Detection Dependencies

The effectiveness of the monitoring pipeline depends on the availability and quality of the expected telemetry.

Important dependencies include:

- Accurate timestamps.
- Consistent asset identifiers.
- Valid event categories.
- Reliable account identifiers.
- Consistent event identifiers.
- Complete source IP information where applicable.
- Sufficient event context for correlation.

Missing or incomplete telemetry will be documented as a monitoring limitation rather than silently treated as evidence that suspicious activity did not occur.

## 9. Inventory Limitations

This inventory describes a simulated environment and does not represent a verified production infrastructure deployment.

The asset functions and expected telemetry are based on the project's design assumptions.

Actual production monitoring requirements would need to be validated against the organization's infrastructure architecture, business processes, regulatory obligations and available logging capabilities.

## 10. Conclusion

The KiliPay Cloud asset inventory establishes the infrastructure components that form the foundation of the security monitoring project.

By identifying each asset's function, criticality, expected telemetry and associated risks, the monitoring pipeline can prioritize relevant events and support more meaningful security investigations.

This inventory will inform detection-rule development, alert severity assessment, risk prioritization and the final incident report.