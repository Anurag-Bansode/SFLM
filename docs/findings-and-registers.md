# Sample findings (fictional)
Timeline is the SLA from discovery.

| Finding | CVSS | Business impact | Root cause | Timeline | Evidence needed to close |
|---|---|---|---|---|---|
| SQL injection | 9.8 Critical | Customer data theft | Concatenated SQL | 7 days | Code diff, negative test, rescan |
| Host header injection | 5.4 Medium | Poisoned reset links | Host header trusted | 60 days | Allow-list config, rescan |
| CSP misconfiguration | 4.7 Medium | Weaker XSS defence | unsafe-inline allowed | 60 days | Response headers, rescan |
| Open redirect | 6.1 Medium | Phishing | Return URL not validated | 60 days | Code diff, rescan |
| KYC validation bypass | 7.1 High | Fraudulent accounts | Client-side check only | 30 days | Server check, abuse tests, account review |

# Risk register
| ID | Risk | Likelihood x impact | Owner | Treatment |
|---|---|---|---|---|
| R-01 | Customer data breach | 2 x 5 = 10 | Application head | Mitigate |
| R-02 | Account takeover or phishing | 3 x 3 = 9 | Digital head | Mitigate |
| R-03 | Fraudulent onboarding | 4 x 5 = 20 | Compliance head | Mitigate, add manual review |

# Corrective action register
| ID | Preventive action | Addresses | Owner | Target | Status |
|---|---|---|---|---|---|
| CA-01 | Parameterised query standard and code scanning | SQL injection | AppSec | 30 days | Open |
| CA-02 | Shared URL and host allow-list | Redirect, host header | Platform | 60 days | Open |
| CA-03 | Standard CSP baseline | CSP | Web team | 90 days | Open |
| CA-04 | Server-side onboarding checks | KYC bypass | KYC team | 30 days | Open |

# Auditor checklist
| Question | Where to look |
|---|---|
| Was it fixed on time? | finding.due, approval, closure |
| Who tested and approved? | rescan, closure |
| What proves the fix? | evidence hash and the original file |
| Has history changed? | chain_valid, compared with a saved chain_head |