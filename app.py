import json
import csv
import io
import os
import re
import requests
from flask import Flask, request, jsonify, render_template, Response
from concurrent.futures import ThreadPoolExecutor, as_completed

app = Flask(__name__)

UA = "EmailOSINT-PersonalTool/2.0"

# ── holehe ────────────────────────────────────────────────────────────────────

def check_holehe(email: str) -> list[dict]:
    try:
        import subprocess, sys
        result = subprocess.run(
            [sys.executable, "-m", "holehe", email, "--only-used", "--no-color"],
            capture_output=True, text=True, timeout=120
        )
        accounts = []
        for line in result.stdout.splitlines():
            line = line.strip()
            if "[+]" in line:
                platform = line.replace("[+]", "").strip()
                accounts.append({"platform": platform, "exists": True, "url": ""})
        return accounts
    except Exception as e:
        return [{"error": str(e)}]


# ── HIBP (full data) ──────────────────────────────────────────────────────────

def check_hibp(email: str, api_key: str = "") -> list[dict]:
    if not api_key:
        return [{"skipped": True, "source": "HIBP", "reason": "No API key"}]
    headers = {"hibp-api-key": api_key, "User-Agent": UA}
    try:
        r = requests.get(
            f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}",
            headers=headers,
            params={"truncateResponse": "false"},
            timeout=12
        )
        if r.status_code == 200:
            return [{
                "source": "HIBP",
                "name": b.get("Name"),
                "title": b.get("Title"),
                "domain": b.get("Domain"),
                "date": b.get("BreachDate"),
                "added_date": b.get("AddedDate"),
                "modified_date": b.get("ModifiedDate"),
                "pwn_count": b.get("PwnCount"),
                "description": re.sub(r'<[^>]+>', '', b.get("Description", "")),
                "logo_path": b.get("LogoPath"),
                "data_classes": b.get("DataClasses", []),
                "is_verified": b.get("IsVerified", False),
                "is_fabricated": b.get("IsFabricated", False),
                "is_sensitive": b.get("IsSensitive", False),
                "is_retired": b.get("IsRetired", False),
                "is_spam_list": b.get("IsSpamList", False),
                "is_malware": b.get("IsMalware", False),
                "is_subscription_free": b.get("IsSubscriptionFree", False),
            } for b in r.json()]
        elif r.status_code == 404:
            return []
        else:
            return [{"error": f"HIBP HTTP {r.status_code}", "source": "HIBP"}]
    except Exception as e:
        return [{"error": str(e), "source": "HIBP"}]


# ── LeakCheck.io (free tier, no key needed for basic) ────────────────────────

def check_leakcheck(email: str, api_key: str = "") -> list[dict]:
    """LeakCheck.io public endpoint — no key for basic lookup."""
    try:
        params = {"key": api_key, "check": email} if api_key else {"check": email}
        # Public (no-key) endpoint returns existence + source names
        url = "https://leakcheck.io/api/public" if not api_key else "https://leakcheck.io/api/v2/query/" + email
        if api_key:
            r = requests.get(url, headers={"X-API-Key": api_key, "User-Agent": UA}, timeout=10)
        else:
            r = requests.get("https://leakcheck.io/api/public", params={"check": email}, headers={"User-Agent": UA}, timeout=10)

        if r.status_code == 200:
            data = r.json()
            if api_key:
                # Full API response
                results = []
                for item in data.get("result", []):
                    results.append({
                        "source": "LeakCheck",
                        "name": item.get("source", {}).get("name", "Unknown"),
                        "date": item.get("source", {}).get("breach_date"),
                        "data_classes": list(item.get("fields", {}).keys()),
                        "pwn_count": None,
                        "description": f"Leaked fields: {', '.join(item.get('fields', {}).keys())}",
                        "is_verified": True,
                        "is_fabricated": False,
                        "is_sensitive": False,
                        "is_retired": False,
                        "is_spam_list": False,
                        "is_malware": False,
                        "sample": {k: v for k, v in item.get("fields", {}).items() if k not in ("password", "hash")}
                    })
                return results if results else []
            else:
                # Public endpoint: {"success": true, "found": 3, "sources": ["Exploit.in", ...]}
                if data.get("found", 0) > 0:
                    return [{
                        "source": "LeakCheck",
                        "name": src,
                        "pwn_count": None,
                        "data_classes": [],
                        "description": "Detected via LeakCheck public API (add LeakCheck key in Settings for full details)",
                        "is_verified": True,
                        "is_fabricated": False,
                        "is_sensitive": False,
                        "is_retired": False,
                        "is_spam_list": False,
                        "is_malware": False,
                    } for src in data.get("sources", [])]
                return []
        return []
    except Exception as e:
        return [{"error": str(e), "source": "LeakCheck"}]


# ── BreachDirectory (RapidAPI, free tier) ────────────────────────────────────

def check_breachdirectory(email: str, rapidapi_key: str = "") -> list[dict]:
    """BreachDirectory via RapidAPI — free tier 50 req/month."""
    if not rapidapi_key:
        return [{"skipped": True, "source": "BreachDirectory", "reason": "No RapidAPI key"}]
    try:
        r = requests.get(
            "https://breachdirectory.p.rapidapi.com/",
            params={"func": "auto", "term": email},
            headers={
                "X-RapidAPI-Key": rapidapi_key,
                "X-RapidAPI-Host": "breachdirectory.p.rapidapi.com",
                "User-Agent": UA
            },
            timeout=12
        )
        if r.status_code == 200:
            data = r.json()
            if data.get("found"):
                results = []
                for item in data.get("result", []):
                    results.append({
                        "source": "BreachDirectory",
                        "name": item.get("sources", ["Unknown"])[0] if item.get("sources") else "Unknown",
                        "date": None,
                        "pwn_count": None,
                        "data_classes": ["email", "password hash"] if item.get("has_password") else ["email"],
                        "description": f"Password hash exposed: {item.get('sha1', 'N/A')[:16]}..." if item.get("sha1") else "Email found in breach",
                        "is_verified": False,
                        "is_fabricated": False,
                        "is_sensitive": False,
                        "is_retired": False,
                        "is_spam_list": False,
                        "is_malware": False,
                        "password_hint": item.get("password", ""),
                    })
                return results
            return []
        return [{"error": f"BreachDirectory HTTP {r.status_code}", "source": "BreachDirectory"}]
    except Exception as e:
        return [{"error": str(e), "source": "BreachDirectory"}]


# ── Proxynova (free, no key) ──────────────────────────────────────────────────

def check_proxynova(email: str) -> list[dict]:
    """Proxynova COMB breach search — free, no key."""
    try:
        domain = email.split("@")[1] if "@" in email else ""
        r = requests.get(
            f"https://api.proxynova.com/comb",
            params={"query": email},
            headers={"User-Agent": UA},
            timeout=10
        )
        if r.status_code == 200:
            data = r.json()
            lines = data.get("lines", [])
            if lines:
                return [{
                    "source": "Proxynova/COMB",
                    "name": "COMB (Compilation of Many Breaches)",
                    "date": "2021-02-01",
                    "pwn_count": 3200000000,
                    "description": "Compilation of Many Breaches — a 3.2B record aggregation of previously leaked credentials. Finding here means the email:password pair appeared in at least one prior breach.",
                    "data_classes": ["Email addresses", "Passwords"],
                    "is_verified": False,
                    "is_fabricated": False,
                    "is_sensitive": True,
                    "is_retired": False,
                    "is_spam_list": False,
                    "is_malware": False,
                    "sample_count": len(lines),
                    "redacted_samples": [l[:6] + "***" + l[l.find(":"): l.find(":")+4] + "***" if ":" in l else l[:8] + "***" for l in lines[:3]],
                }]
            return []
        return []
    except Exception as e:
        return [{"error": str(e), "source": "Proxynova/COMB"}]


# ── DeHashed (paid but cheap, $3/mo) ─────────────────────────────────────────

def check_dehashed(email: str, dehashed_email: str = "", dehashed_key: str = "") -> list[dict]:
    """DeHashed API — requires subscription ($3/mo). Returns rich data."""
    if not dehashed_email or not dehashed_key:
        return [{"skipped": True, "source": "DeHashed", "reason": "No DeHashed credentials"}]
    try:
        r = requests.get(
            "https://api.dehashed.com/search",
            params={"query": f"email:{email}", "size": 20},
            auth=(dehashed_email, dehashed_key),
            headers={"Accept": "application/json", "User-Agent": UA},
            timeout=12
        )
        if r.status_code == 200:
            data = r.json()
            entries = data.get("entries") or []
            # Group by database_name
            dbs: dict[str, dict] = {}
            for entry in entries:
                db = entry.get("database_name", "Unknown")
                if db not in dbs:
                    dbs[db] = {
                        "source": "DeHashed",
                        "name": db,
                        "date": None,
                        "pwn_count": None,
                        "data_classes": set(),
                        "description": f"Found in DeHashed database: {db}",
                        "is_verified": True,
                        "is_fabricated": False,
                        "is_sensitive": True,
                        "is_retired": False,
                        "is_spam_list": False,
                        "is_malware": False,
                        "entries": []
                    }
                # Collect data types
                for field in ["username", "password", "hashed_password", "ip_address", "phone", "address", "name"]:
                    if entry.get(field):
                        dbs[db]["data_classes"].add(field.replace("_", " ").title())
                # Safe partial entry
                safe_entry = {
                    "id": entry.get("id"),
                    "username": entry.get("username"),
                    "name": entry.get("name"),
                    "phone": entry.get("phone"),
                    "address": entry.get("address"),
                    "ip_address": entry.get("ip_address"),
                    "password_hint": (entry.get("password") or "")[:2] + "***" if entry.get("password") else None,
                    "hash_hint": (entry.get("hashed_password") or "")[:12] + "..." if entry.get("hashed_password") else None,
                    "vin": entry.get("vin"),
                }
                dbs[db]["entries"].append({k: v for k, v in safe_entry.items() if v})

            results = []
            for db_name, db_data in dbs.items():
                db_data["data_classes"] = list(db_data["data_classes"])
                results.append(db_data)
            return results if results else []
        elif r.status_code == 401:
            return [{"error": "Invalid DeHashed credentials", "source": "DeHashed"}]
        return [{"error": f"DeHashed HTTP {r.status_code}", "source": "DeHashed"}]
    except Exception as e:
        return [{"error": str(e), "source": "DeHashed"}]


# ── Hudson Rock ───────────────────────────────────────────────────────────────

def check_hudson_rock(email: str) -> dict:
    try:
        r = requests.get(
            "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email",
            params={"email": email},
            timeout=10
        )
        if r.status_code == 200:
            data = r.json()
            stealers = data.get("stealers", [])
            return {"found": len(stealers) > 0, "count": len(stealers), "stealers": stealers[:5]}
        return {"found": False, "error": f"Status {r.status_code}"}
    except Exception as e:
        return {"found": False, "error": str(e)}


# ── EmailRep ──────────────────────────────────────────────────────────────────

def check_emailrep(email: str) -> dict:
    try:
        r = requests.get(
            f"https://emailrep.io/{email}",
            headers={"User-Agent": UA},
            timeout=10
        )
        if r.status_code == 200:
            data = r.json()
            return {
                "reputation": data.get("reputation", "unknown"),
                "suspicious": data.get("suspicious", False),
                "references": data.get("references", 0),
                "details": data.get("details", {}),
                "profiles": data.get("profiles", [])
            }
        return {"error": f"EmailRep HTTP {r.status_code}"}
    except Exception as e:
        return {"error": str(e)}


# ── risk ──────────────────────────────────────────────────────────────────────

def calculate_risk(social_accounts, breaches, infostealer, reputation) -> dict:
    score = 0
    factors = []

    real_breaches = [b for b in breaches if not b.get("skipped") and not b.get("error")]
    bc = len(real_breaches)
    if bc > 10:
        score += 50; factors.append(f"{bc} data breaches found")
    elif bc > 5:
        score += 35; factors.append(f"{bc} data breaches found")
    elif bc > 0:
        score += 20; factors.append(f"{bc} data breach(es) found")

    # sensitive breaches extra weight
    sensitive = [b for b in real_breaches if b.get("is_sensitive")]
    if sensitive:
        score += 10; factors.append(f"{len(sensitive)} sensitive breach(es)")

    if infostealer.get("found"):
        score += 35; factors.append("Found in infostealer logs")

    rep = reputation.get("reputation", "")
    if rep in ("low", "none"):
        score += 5
    if reputation.get("suspicious"):
        score += 20; factors.append("Flagged as suspicious")

    social_count = len([a for a in social_accounts if a.get("exists")])
    if social_count > 10:
        score += 10; factors.append(f"Active on {social_count} platforms")

    level = "LOW" if score < 25 else "MEDIUM" if score < 55 else "HIGH"
    return {"score": min(score, 100), "level": level, "factors": factors}


# ── routes ────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/settings")
def settings():
    return render_template("settings.html")


@app.route("/api/lookup", methods=["POST"])
def lookup():
    body = request.get_json(force=True)
    email = (body.get("email") or "").strip().lower()
    hibp_key         = (body.get("hibp_key") or "").strip()
    leakcheck_key    = (body.get("leakcheck_key") or "").strip()
    rapidapi_key     = (body.get("rapidapi_key") or "").strip()
    dehashed_email   = (body.get("dehashed_email") or "").strip()
    dehashed_key     = (body.get("dehashed_key") or "").strip()

    if not email or "@" not in email:
        return jsonify({"error": "Invalid email address"}), 400

    results = {"email": email, "social_accounts": [], "breaches": [], "infostealer": {}, "reputation": {}, "risk": {}}

    with ThreadPoolExecutor(max_workers=8) as ex:
        futures = {
            ex.submit(check_holehe, email):                                          "social_accounts",
            ex.submit(check_hibp, email, hibp_key):                                 "_breaches_hibp",
            ex.submit(check_leakcheck, email, leakcheck_key):                       "_breaches_lc",
            ex.submit(check_breachdirectory, email, rapidapi_key):                  "_breaches_bd",
            ex.submit(check_proxynova, email):                                       "_breaches_pn",
            ex.submit(check_dehashed, email, dehashed_email, dehashed_key):         "_breaches_dh",
            ex.submit(check_hudson_rock, email):                                     "infostealer",
            ex.submit(check_emailrep, email):                                        "reputation",
        }
        partial: dict[str, list] = {k: [] for k in ["_breaches_hibp","_breaches_lc","_breaches_bd","_breaches_pn","_breaches_dh"]}

        for future in as_completed(futures):
            key = futures[future]
            try:
                val = future.result()
                if key.startswith("_breaches_"):
                    partial[key] = val if isinstance(val, list) else [val]
                else:
                    results[key] = val
            except Exception as e:
                if key.startswith("_breaches_"):
                    partial[key] = [{"error": str(e)}]
                else:
                    results[key] = {"error": str(e)}

    # merge all breach sources
    all_breaches = []
    for lst in partial.values():
        all_breaches.extend(lst)
    results["breaches"] = all_breaches

    results["risk"] = calculate_risk(
        results["social_accounts"], results["breaches"],
        results["infostealer"], results["reputation"]
    )
    return jsonify(results)


@app.route("/api/export/json")
def export_json():
    data = request.args.get("data", "{}")
    return Response(data, mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=osint-report.json"})


@app.route("/api/export/csv")
def export_csv():
    data = json.loads(request.args.get("data", "{}"))
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Email OSINT Report"])
    w.writerow(["Email", data.get("email", "")])
    w.writerow(["Risk Level", data.get("risk", {}).get("level", "")])
    w.writerow([])
    w.writerow(["=== Social Accounts ==="])
    w.writerow(["Platform", "URL"])
    for s in data.get("social_accounts", []):
        if s.get("exists"):
            w.writerow([s.get("platform"), s.get("url", "")])
    w.writerow([])
    w.writerow(["=== Breaches ==="])
    w.writerow(["Source","Name","Domain","Date","Pwn Count","Data Classes","Verified","Sensitive","Description"])
    for b in data.get("breaches", []):
        if not b.get("skipped") and not b.get("error"):
            w.writerow([
                b.get("source",""),b.get("name",""),b.get("domain",""),
                b.get("date",""),b.get("pwn_count",""),
                ", ".join(b.get("data_classes",[])),
                b.get("is_verified",""),b.get("is_sensitive",""),
                b.get("description","")[:200]
            ])
    out.seek(0)
    return Response(out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=osint-report.csv"})


@app.route("/api/gemini", methods=["POST"])
def gemini_proxy():
    """Proxy Gemini API call — keeps key server-side after first use, or accept from body."""
    body = request.get_json(force=True)
    api_key = (body.get("api_key") or "").strip()
    prompt  = (body.get("prompt") or "").strip()

    if not api_key:
        return jsonify({"error": "No Gemini API key provided"}), 400
    if not prompt:
        return jsonify({"error": "No prompt provided"}), 400

    try:
        r = requests.post(
            f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={api_key}",
            json={"contents": [{"parts": [{"text": prompt}]}],
                  "generationConfig": {"temperature": 0.4, "maxOutputTokens": 2048}},
            timeout=30
        )
        if r.status_code == 200:
            data = r.json()
            text = data["candidates"][0]["content"]["parts"][0]["text"]
            return jsonify({"text": text})
        else:
            return jsonify({"error": f"Gemini API error {r.status_code}: {r.text[:300]}"}), r.status_code
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/username_scan", methods=["POST"])
def username_scan():
    """Scan a username across platforms using Sherlock."""
    body = request.get_json(force=True)
    username = (body.get("username") or "").strip()
    if not username:
        return jsonify({"error": "No username provided"}), 400
    try:
        import subprocess, sys
        result = subprocess.run(
            [sys.executable, "-m", "sherlock", username, "--print-found", "--no-color", "--timeout", "10"],
            capture_output=True, text=True, timeout=180
        )
        found = []
        for line in result.stdout.splitlines():
            line = line.strip()
            if line.startswith("[+]"):
                parts = line[3:].strip().split(":", 1)
                platform = parts[0].strip() if parts else "Unknown"
                url = parts[1].strip() if len(parts) > 1 else ""
                found.append({"platform": platform, "url": url, "exists": True})
        return jsonify({"username": username, "results": found, "count": len(found)})
    except FileNotFoundError:
        return jsonify({"error": "sherlock not installed — run: pip install sherlock-project", "results": []}), 200
    except Exception as e:
        return jsonify({"error": str(e), "results": []}), 200


if __name__ == "__main__":
    app.run(debug=True, port=5000)