from datetime import date, timedelta

SLA_DAYS ={"Critical":7,"High":30,"Medium":60,"Low":90}

def severity(score:float) -> str:
    if not 0 < score <=10:
        raise ValueError  ("Score must be above 0 and at most 10")
    if score>=9:
        return "Critical"
    if score >=7:
        return "High"
    if score >= 4:
        return "Medium"
    return "Low"

def due_date(discovered:date, score:float) -> date:
    return discovered + timedelta(days=SLA_DAYS[severity(score)])
