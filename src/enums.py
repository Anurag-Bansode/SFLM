from enum import IntEnum

Severity = IntEnum("Severity", "LOW MEDIUM HIGH CRITICAL")
Status = IntEnum("Status", "NEW TRIAGED IN_REMEDIATION PENDING_RESCAN "
                           "PENDING_CLOSURE CLOSED RISK_ACCEPTED")