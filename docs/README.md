# Security Findings Lifecycle & Remediation Management Platform

Tracks a security finding from discovery to approved closure. All data is fictional.

## Run it
Requires Python 3.10+. No dependencies.

```bash
python -m unittest discover tests
python src/seed.py      # writes dashboard.html
```

## Highlights
- CVSS-based SLA deadlines
- Segregation of duties for testing, closure and risk approval
- Risk acceptance and exception workflows
- Hash-chained audit trail
- Role-based HTTP API with a separate service layer

## Documentation
- [Requirements](docs/equirements.md)
- [Architecture and data model](docs/architecture.md)
- [Framework mapping](docs/compliance.md)
- [Findings, registers and auditor checklist](docs/findings-and-registers.md)

## Limitations
A learning and portfolio project, not production software. It has demo authentication,
stores evidence hashes only and sends no notifications.