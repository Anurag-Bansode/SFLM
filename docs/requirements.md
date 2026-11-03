# Requirements

## Business problem
Findings tracked in spreadsheets lack clear owners, miss deadlines and cannot prove closure.

## Business requirements
| ID | Requirement | Status |
|---|---|---|
| BR-01 | Register and score findings (CVSS) | Built |
| BR-02 | SLA: Critical 7, High 30, Medium 60, Low 90 days | Built |
| BR-03 | Record root cause, asset owner and assignee | Built |
| BR-04 | Hash submitted evidence | Built (file not stored) |
| BR-05 | Rescan before closure | Built |
| BR-06 | Risk acceptance (max 365 days) and exception (max 90) | Built |
| BR-07 | Executive reporting | Built |
| BR-08 | Notifications and escalation | Planned |

## Security requirements
| ID | Requirement | Status |
|---|---|---|
| SR-01 | Role and ownership checks on actions | Built |
| SR-02 | Independent testing and approval | Built |
| SR-03 | Hash-chained audit log of finding changes | Built |
| SR-04 | Single sign-on with MFA | Planned (static demo tokens) |
| SR-05 | TLS and encryption at rest | Planned |
| SR-06 | Evidence type checks and malware scanning | Planned |