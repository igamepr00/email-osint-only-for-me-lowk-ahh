import json
import csv
import io
import requests
from flask import Flask, request, jsonify, render_template, Response
from concurrent.futures import ThreadPoolExecutor, as_completed

app = Flask(__name__)

# ----------------------------------------------------------------------
# Helper: HIBP (full fields)
def check_hibp_full(email: str, api_key: str = "") -> dict:
    """Return full breach data from HIBP."""
    if not api_key:
        return {"error": "No HIBP API key provided", "breaches": []}
    headers = {"hibp-api-key": api_key, "User-Agent": "EmailOSINT-PersonalTool"}
    try:
        r = requests.get(
            f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}",
            headers=headers,
            params={"truncateResponse": "false"},
            timeout=15
        )
        if r.status_code == 200:
            breaches = r.json()
            enriched = []
            for b in breaches:
                enriched.append({
                    "name": b.get("Name"),
                    "domain": b.get("Domain"),
                    "breachDate": b.get("BreachDate"),
                    "addedDate": b.get("AddedDate"),
                    "modifiedDate": b.get("ModifiedDate"),
                    "pwnCount": b.get("PwnCount"),
                    "description": b.get("Description"),
                    "dataClasses": b.get("DataClasses", []),
                    "isVerified": b.get("IsVerified", False),
                    "isFabricated": b.get("IsFabricated", False),
                    "isSensitive": b.get("IsSensitive", False),
                    "isRetired": b.get("IsRetired", False),
                    "isSpam": b.get("IsSpam", False),
                    "logoPath": b.get("LogoPath", ""),
                    "source": "HIBP"
                })
            return {"error": None, "breaches": enriched}
        elif r.status_code == 404:
            return {"error": None, "breaches": []}
        else:
            return {"error": f"HIBP returned {r.status_code}", "breaches": []}
    except Exception as e:
        return {"error": str(e), "breaches": []}

# ----------------------------------------------------------------------
# Helper: holehe (social accounts) – uses library directly, no subprocess
def check_holehe(email: str) -> list:
    """Return list of social platforms where email is registered."""
    try:
        import asyncio
        from holehe.core import check_email
        from holehe.localuseragent import ua

        async def _run():
            results = await check_email(email, ua, None)
            accounts = []
            for module in results:
                if module.get("exists") and not module.get("rateLimit"):
                    accounts.append({
                        "platform": module.get("name", "unknown"),
                        "url": module.get("uri", ""),
                        "exists": True,
                        "method": module.get("method", "")
                    })
            return accounts

        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        return loop.run_until_complete(_run())
    except Exception as e:
        return [{"error": str(e)}]

# ----------------------------------------------------------------------
# Helper: Hudson Rock (infostealer logs)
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
            return {
                "found": len(stealers) > 0,
                "count": len(stealers),
                "stealers": stealers[:5]
            }
        return {"found": False, "error": f"Status {r.status_code}"}
    except Exception as e:
        return {"found": False, "error": str(e)}

# ----------------------------------------------------------------------
# Helper: EmailRep.io (reputation + profiles)
def check_emailrep(email: str) -> dict:
    try:
        r = requests.get(
            f"https://emailrep.io/{email}",
            headers={"User-Agent": "EmailOSINT-PersonalTool"},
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
        return {"error": f"EmailRep returned {r.status_code}"}
    except Exception as e:
        return {"error": str(e)}

# ----------------------------------------------------------------------
# Helper: XposedOrNot (if installed)
def check_xposed(email: str) -> dict:
    try:
        from xposedornot import XposedOrNot
        xon = XposedOrNot()
        result = xon.check_email(email)
        if result and isinstance(result, dict):
            # Return summary and metrics
            return {
                "breaches": result.get("Breaches", []),
                "metrics": result.get("BreachMetrics", {}),
                "exposed_data": result.get("ExposedDataTypes", [])
            }
        return {"error": "No data"}
    except ImportError:
        return {"error": "XposedOrNot not installed"}
    except Exception as e:
        return {"error": str(e)}

# ----------------------------------------------------------------------
# Risk scoring
def calculate_risk(social_accounts, breaches, infostealer, reputation) -> dict:
    score = 0
    factors = []

    breach_count = len(breaches)
    if breach_count > 5:
        score += 40
        factors.append(f"{breach_count} data breaches found")
    elif breach_count > 0:
        score += 20
        factors.append(f"{breach_count} data breach(es) found")

    if infostealer.get("found"):
        score += 35
        factors.append("Found in infostealer logs")

    rep = reputation.get("reputation", "")
    if rep == "high":
        score += 0
    elif rep == "medium":
        score += 10
    elif rep in ("low", "none"):
        score += 5

    if reputation.get("suspicious"):
        score += 20
        factors.append("Flagged as suspicious")

    social_count = len([a for a in social_accounts if a.get("exists")])
    if social_count > 10:
        score += 10
        factors.append(f"Active on {social_count} platforms")

    level = "LOW" if score < 25 else "MEDIUM" if score < 55 else "HIGH"
    return {"score": min(score, 100), "level": level, "factors": factors}

# ----------------------------------------------------------------------
# Routes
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
    hibp_key = (body.get("hibp_key") or "").strip()

    if not email or "@" not in email:
        return jsonify({"error": "Invalid email address"}), 400

    results = {
        "email": email,
        "social_accounts": [],
        "breaches": [],
        "infostealer": {},
        "reputation": {},
        "xposed": {},
        "risk": {}
    }

    with ThreadPoolExecutor(max_workers=5) as ex:
        futures = {
            ex.submit(check_holehe, email): "social_accounts",
            ex.submit(check_hibp_full, email, hibp_key): "hibp",
            ex.submit(check_hudson_rock, email): "infostealer",
            ex.submit(check_emailrep, email): "reputation",
            ex.submit(check_xposed, email): "xposed",
        }
        for future in as_completed(futures):
            key = futures[future]
            try:
                result = future.result()
                if key == "hibp":
                    results["breaches"] = result.get("breaches", [])
                    if result.get("error"):
                        results["hibp_error"] = result["error"]
                else:
                    results[key] = result
            except Exception as e:
                results[key] = {"error": str(e)}

    results["risk"] = calculate_risk(
        results["social_accounts"],
        results["breaches"],
        results["infostealer"],
        results["reputation"]
    )
    return jsonify(results)

# ----------------------------------------------------------------------
# Export endpoints
@app.route("/api/export/json")
def export_json():
    data = request.args.get("data", "{}")
    return Response(data, mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=osint-report.json"})

@app.route("/api/export/csv")
def export_csv():
    data = json.loads(request.args.get("data", "{}"))
    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow(["Email OSINT Report"])
    writer.writerow(["Email", data.get("email", "")])
    writer.writerow(["Risk Level", data.get("risk", {}).get("level", "")])
    writer.writerow([])

    writer.writerow(["=== Social Accounts ==="])
    writer.writerow(["Platform", "URL", "Exists"])
    for s in data.get("social_accounts", []):
        if s.get("exists"):
            writer.writerow([s.get("platform"), s.get("url", ""), s.get("exists")])

    writer.writerow([])
    writer.writerow(["=== Breaches ==="])
    writer.writerow(["Name", "Domain", "Date", "Pwn Count"])
    for b in data.get("breaches", []):
        if b.get("name"):
            writer.writerow([b.get("name"), b.get("domain"), b.get("breachDate"), b.get("pwnCount")])

    output.seek(0)
    return Response(output.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=osint-report.csv"})

if __name__ == "__main__":
    app.run(debug=True, port=5000)