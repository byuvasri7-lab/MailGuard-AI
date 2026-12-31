"""Creates synthetic (dummy) CSV data for MailGuard AI. Standard library only."""
import csv, json, random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(42)
DATA = Path(__file__).parent / "data"
names = ["Arun", "Priya", "Karthik", "Divya", "Suresh", "Meena", "Rahul", "Anitha", "Vijay", "Lakshmi"]
topics = ["project review", "lab record", "team meeting", "seminar", "library book", "exam timetable",
          "internship report", "hostel fee receipt", "workshop", "sports day"]
days = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"]
products = ["smartphone", "laptop", "holiday package", "gift voucher", "fitness kit", "loan offer",
            "online course", "smartwatch"]
brands = ["SampleBank", "DemoPay", "TestMail", "ExampleShop", "MockCloud"]

T = {
 "safe": [
  ("Reminder: {t} on {d}", "Hi {n}, this is a reminder about the {t} on {d} at {h} AM. Please bring your notes. Thanks, {m}"),
  ("Notes from the {t}", "Dear {n}, I have attached the notes from the {t}. Let me know by {d} if anything is missing. Regards, {m}"),
  ("Question about the {t}", "Hello {n}, can we discuss the {t} after class on {d}? I will be free after {h}. {m}"),
  ("Schedule update: {t}", "{n}, the {t} has moved to {d}. Details are on the college portal https://portal.example.edu/notices . {m}"),
 ],
 "spam": [
  ("{p} at {o}% off today!", "Dear customer, buy our {p} at {o}% discount. Limited stock. Order now at http://deals.example.com/{c} Unsubscribe anytime."),
  ("Congratulations {n}, you won a {p}", "You are our lucky winner! Claim your FREE {p} before {d}. Visit http://win.example.net/{c} now!!!"),
  ("Earn money from home, {n}", "Work only {h} hours and earn big every week. No experience needed. Join today: http://jobs.example.org/{c}"),
  ("Exclusive {p} deal just for you", "Hurry {n}! Cheapest {p} of the season. Extra {o}% cashback until {d}. Reply YES to subscribe."),
 ],
 "phishing": [
  ("Urgent: your {b} account is locked", "Dear user, unusual login detected. Verify your password within {h} hours at http://192.0.2.{x}/verify or your account will be closed."),
  ("{b} security alert for {n}", "Your {b} access expires {d}. Confirm your login details immediately: http://{lb}-secure-login.example.test/{c}"),
  ("Payment failed on {b}", "{n}, we could not process your payment. Update your card information now at http://{lb}.com@198.51.100.{x}/pay to avoid suspension."),
  ("Action required: KYC update for {b}", "Your KYC is pending. Submit your OTP and PIN before {d} at http://update-{lb}.invalid/{c} or services will stop."),
 ],
}

def fill(text):
    b = random.choice(brands)
    n, m = random.sample(names, 2)
    return dict(t=random.choice(topics), d=random.choice(days), n=n, m=m, h=random.randint(2, 11),
                p=random.choice(products), o=random.choice([20, 30, 40, 50, 70]), b=b, lb=b.lower(),
                c=random.randint(1000, 9999), x=random.randint(1, 254))

def emails(per_class=200):
    rows, seen = [], set()
    for label, templates in T.items():
        count = 0
        while count < per_class:
            s, body = templates[count % len(templates)]
            v = fill(s)
            row = (s.format(**v), body.format(**v), label)
            if row not in seen:
                seen.add(row); rows.append(row); count += 1
    random.shuffle(rows)
    return [(i, *r) for i, r in enumerate(rows, 1)]

def history(rows, n=50):
    risk = {"safe": "low", "spam": "suspicious", "phishing": "high"}
    why = {"safe": "No obvious warning signs (demo)", "spam": "Promotional wording (demo)",
           "phishing": "Asks for urgent verification through an unusual link (demo)"}
    start = datetime(2026, 12, 1, 9, 0)
    out = []
    for i, (_, subject, body, label) in enumerate(random.sample(rows, n), 1):
        urls = [w for w in body.split() if w.startswith("http")]
        when = start + timedelta(hours=11 * i, minutes=random.randint(0, 59))
        out.append((i, subject, body[:60] + "...", label, risk[label],
                    round(random.uniform(0.70, 0.98), 2), json.dumps([why[label]]),
                    json.dumps(urls), when.isoformat()))
    return out

def write(name, header, rows):
    with open(DATA / name, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(header); w.writerows(rows)

if __name__ == "__main__":
    DATA.mkdir(exist_ok=True)
    e = emails()
    write("emails.csv", ["id", "subject", "body", "label"], e)
    write("scan_history.csv", ["id", "subject", "preview", "prediction", "risk_level",
                               "confidence", "reasons", "urls", "created_at"], history(e))
