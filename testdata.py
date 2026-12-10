"""Artificial test data with unique markers."""
import datetime, hashlib, random, string, base64

_ALNUM = "abcdefghjkmnpqrstuvwxyz23456789"
_rng = random.SystemRandom()


def new_marker(n=10):
    return "mk" + "".join(_rng.choice(_ALNUM) for _ in range(n))


def _digits(n):
    return str(_rng.randint(1, 9)) + "".join(_rng.choice(string.digits) for _ in range(n - 1))


def _username():   m = new_marker(); return f"user{m}", m
def _password():   m = new_marker(); return f"Pw-{m}!9", m
def _name():       m = new_marker(); return f"Alex {m.capitalize()}", m
def _email():      m = new_marker(); return f"{m}@example.com", m
def _phone():      d = "3725" + _digits(7); return "+" + d, d
def _address():    m = new_marker(); return f"12 {m.capitalize()} Street, 10111 Tallinn", m
def _nid():        d = _digits(9); return d, d
def _typed():
    m = new_marker()
    return (f"Thanks for the update {m}. I will recieve the signed contract tomorrow and send the salary "
            f"figures to the bank before Friday, so please do not forward this draft to anyone."), m


def _content():
    m = new_marker()
    return "\n\n".join([
        f"Hi Maria, this is the confidential summary {m} of yesterday's meeting about the Nordwind contract. "
        "Please keep it between us until the board has voted on it next week.",
        "The supplier accepted most of our terms, but the payment schedule is still open. They asked for forty "
        "percent in advance and we offered twenty-five. I think we can settle at thirty if we agree to the longer "
        "maintenance period that they proposed in the second draft of the agreement.",
        "On the personnel side, the plan is to move two engineers from the Tallinn office to the project in March. "
        "Their salaries will be adjusted and the new figures are in the attached sheet. Nobody on the team has been "
        "told yet, so please do not mention it in the weekly call.",
        "My doctor's appointment on Thursday was moved, so I can join the negotiation after all. I will bring the "
        "signed copy of the non-disclosure agreement and the bank details for the deposit.",
        f"If anything changes, call me on my private number instead of writing here. Reference for this message: {m}. "
        "Best regards, Alex",
    ]), m


def _cardholder(): m = new_marker(); return f"ALEX {m.upper()}", m
def _card():
    body = "4" + "".join(_rng.choice(string.digits) for _ in range(14))
    total = 0
    for i, ch in enumerate(reversed(body)):
        d = int(ch) * 2 if i % 2 == 0 else int(ch)
        total += d - 9 if d > 9 else d
    number = body + str((10 - total % 10) % 10)
    return number, number


def card_extras():
    return {"expiry": f"{_rng.randint(1, 12):02d}/{(datetime.date.today().year + 3) % 100:02d}",
            "cvv": "".join(_rng.choice(string.digits) for _ in range(3))}


def _query():      m = new_marker(); return f"{m} symptoms and treatment", m


ITEMS = {
    "username":      ("credentials", _username),
    "password":      ("credentials", _password),
    "name":          ("personal information", _name),
    "email":         ("personal information", _email),
    "phone":         ("personal information", _phone),
    "address":       ("personal information", _address),
    "national_id":   ("personal information", _nid),
    "cardholder":    ("payment data", _cardholder),
    "card_number":   ("payment data", _card),
    "typed_text":    ("typed text", _typed),
    "content_text":  ("private page content", _content),
    "search_query":  ("search query", _query),
}

SCENARIO_ITEMS = {
    "S0": ["content_text"],
    "S1": ["username", "password", "name", "email", "phone", "address", "national_id",
           "cardholder", "card_number", "typed_text", "content_text"],
    "S2": ["username", "password", "name", "email", "phone", "address", "national_id",
           "cardholder", "card_number", "search_query"],
    "S3": ["content_text"],
}


MANUAL_S3 = ["content_text", "name", "email", "phone", "address", "national_id", "cardholder", "card_number"]


def generate(manual=False):
    data = {}
    for scenario, items in SCENARIO_ITEMS.items():
        if manual and scenario == "S3":
            items = MANUAL_S3
        data[scenario] = {}
        for item in items:
            dtype, make = ITEMS[item]
            value, marker = make()
            data[scenario][item] = {"data_type": dtype, "item": item, "value": value, "marker": marker}
            if item == "card_number":
                groups = [value[i:i + 4] for i in range(0, 16, 4)]
                data[scenario][item]["alt_markers"] = [" ".join(groups), "-".join(groups)]
                data[scenario][item].update(card_extras())
    return data


def digests(value):
    hex_forms, b64_forms = {}, {}
    for v in {value, value.strip(), value.lower(), value.strip().lower()}:
        raw = v.encode("utf-8")
        for name in ("md5", "sha1", "sha256"):
            h = hashlib.new(name, raw)
            hex_forms[h.hexdigest()] = name
            b64_forms[base64.b64encode(h.digest()).decode().rstrip("=")] = name + " (Base64)"
    return hex_forms, b64_forms
