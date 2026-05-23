# Email OSINT Tool

A personal, local web app for email footprint analysis. No user accounts, no cloud dependencies.

## Features

| Module | Source | Key required? |
|---|---|---|
| Social accounts (~120+ platforms) | holehe | No |
| Data breaches | Have I Been Pwned | Optional (free) |
| Infostealer logs | Hudson Rock | No |
| Email reputation | EmailRep.io | No (~100/day free) |
| Interactive graph | D3.js (in browser) | — |
| Export | JSON / CSV / PDF | — |

## Setup

### 1. Install Python dependencies

```bash
pip install -r requirements.txt
```

> Requires Python 3.10+

### 2. Run the app

```bash
python app.py
```

### 3. Open in browser

```
http://localhost:5000
```

## Optional: HIBP API Key

To enable data breach lookups:

1. Get a free API key at https://haveibeenpwned.com/API/Key
2. Open http://localhost:5000/settings
3. Paste your key and click **Save Settings**

The key is stored only in your browser's `localStorage` — never on the server.

## How it works

1. Enter an email → click **Investigate** (or press Enter)
2. The backend runs all checks concurrently
3. Results appear in tabbed panels: Summary, Social, Breaches, Logs, Graph
4. Export the report as JSON, CSV, or PDF

## Project structure

```
email-osint/
├── app.py               # Flask backend
├── requirements.txt
├── templates/
│   ├── index.html       # Main UI
│   └── settings.html    # Settings page
└── static/
    ├── style.css
    └── script.js
```

## Legal notice

This tool is for **personal use only**. Only investigate email addresses you own or have explicit permission to investigate. Respect applicable laws and the terms of service of any APIs used.
