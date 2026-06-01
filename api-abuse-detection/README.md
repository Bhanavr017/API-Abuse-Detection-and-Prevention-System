# 🛡 API Abuse Detection & Prevention System

A production-ready API security middleware built with **FastAPI**, **Redis**, **SQLite**, and **Machine Learning** that automatically detects and blocks abusive API behaviour in real time.

![Python](https://img.shields.io/badge/Python-3.12-blue?style=flat-square&logo=python)
![FastAPI](https://img.shields.io/badge/FastAPI-0.136-green?style=flat-square&logo=fastapi)
![Redis](https://img.shields.io/badge/Redis-7.0-red?style=flat-square&logo=redis)
![License](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)

---

## 🚀 Features

- **Sliding Window Rate Limiting** — Per-minute and per-hour request limits using Redis Sorted Sets
- **Pattern-Based Abuse Detection** — Detects SQL injection, path traversal, XSS, and more
- **Auto-Blocking** — Automatically blocks IPs/API keys after configurable violation threshold
- **ML Anomaly Detection** — Isolation Forest model detects unusual traffic patterns
- **Live Dashboard** — Real-time monitoring UI with request logs, charts, and unblock tool
- **API Key Management** — Generate, validate, and revoke API keys
- **Admin API** — Full REST API for stats, logs, abuse events, and management

---

## 🏗 Architecture

```
Incoming Request
       │
       ▼
┌─────────────────────┐
│  Block Check        │ ← Redis: blocked:{identifier}
├─────────────────────┤
│  Rate Limit Check   │ ← Redis: sliding window ZSET
├─────────────────────┤
│  Payload Inspection │ ← Pattern matching (SQLi, LFI, XSS)
├─────────────────────┤
│  Request Logging    │ ← Redis Stream (XADD)
├─────────────────────┤
│  Application Layer  │ ← FastAPI routes
└─────────────────────┘
```

---

## 📦 Tech Stack

| Layer | Technology |
|-------|-----------|
| Web Framework | FastAPI + Uvicorn |
| Rate Limiting | Redis 7 (Sorted Sets) |
| Database | SQLite + SQLAlchemy (async) |
| ML Model | scikit-learn (Isolation Forest) |
| Dashboard | HTML5 + Chart.js |
| Runtime | Python 3.12 |

---

## ⚡ Quick Start

### Prerequisites
```bash
sudo apt install python3 python3-venv redis-server -y
sudo systemctl start redis-server
```

### Installation
```bash
git clone https://github.com/yourusername/api-abuse-detection
cd api-abuse-detection
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
```

### Configuration
Edit `.env`:
```env
SECRET_KEY=your_secret_key_here
DATABASE_URL=sqlite+aiosqlite:///./abuse_detection.db
REDIS_URL=redis://localhost:6379
RATE_LIMIT_PER_MINUTE=60
RATE_LIMIT_PER_HOUR=1000
BLOCK_THRESHOLD=5
```

### Run
```bash
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

### Dashboard
```bash
python3 -m http.server 8001 --directory .
# Open http://localhost:8001/dashboard.html
```

---

## 📖 API Reference

### Auth
| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/auth/generate-key?owner=name` | Generate a new API key |
| GET | `/auth/validate-key/{key}` | Validate an existing key |

### Protected API
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/data` | Protected endpoint (requires X-API-Key header) |
| POST | `/api/submit` | Submit data |

### Admin
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/admin/stats/{identifier}` | Rate limit stats & block status |
| GET | `/admin/logs?count=50` | Recent request logs |
| GET | `/admin/abuse-events` | Abuse event history |
| DELETE | `/admin/unblock/{identifier}` | Unblock an IP or API key |
| POST | `/admin/train-model` | Train ML anomaly detector |
| POST | `/admin/analyze/{identifier}` | Run ML analysis on identifier |

---

## 🧪 Testing

```bash
# Generate API key
curl -X POST "http://localhost:8000/auth/generate-key?owner=testuser"

# Hit protected endpoint
curl -H "X-API-Key: YOUR_KEY" http://localhost:8000/api/data

# Simulate rate limiting
for i in {1..70}; do
  curl -s -H "X-API-Key: YOUR_KEY" http://localhost:8000/api/data > /dev/null
done

# Test SQL injection detection
curl "http://localhost:8000/api/data?id=1%20union%20select%20*%20from%20users"

# Test path traversal detection
curl "http://localhost:8000/api/data?path=../etc/passwd"

# Train ML model
curl -X POST http://localhost:8000/admin/train-model

# Check stats
curl http://localhost:8000/admin/stats/YOUR_KEY
```

---

## 🔍 Detection Patterns

The system detects the following attack patterns:

| Attack Type | Patterns Detected |
|-------------|------------------|
| Path Traversal | `../`, `..\`, `..%2f`, `..%5c`, `%2e%2e` |
| SQL Injection | `union select`, `drop table`, `select%20`, `union%20` |
| XSS | `<script` |
| Command Injection | `cmd=`, `exec(`, `eval(` |
| Null Byte | `%00` |
| LFI | `/etc/passwd` |

---

## 📁 Project Structure

```
api-abuse-detection/
├── app/
│   ├── __init__.py
│   ├── main.py                  # FastAPI app entry point
│   ├── config.py                # Pydantic settings
│   ├── middleware/
│   │   ├── __init__.py
│   │   ├── rate_limiter.py      # Sliding window rate limiter
│   │   └── abuse_detector.py   # Core detection middleware
│   ├── routes/
│   │   ├── __init__.py
│   │   ├── auth.py              # API key management
│   │   ├── api.py               # Protected endpoints
│   │   └── admin.py             # Admin & monitoring
│   └── ml/
│       ├── __init__.py
│       └── anomaly_detector.py  # Isolation Forest model
├── dashboard.html               # Live monitoring dashboard
├── .env                         # Environment config
├── requirements.txt             # Python dependencies
└── README.md
```

---

## 🤖 ML Anomaly Detection

The Isolation Forest model extracts 4 features per request:

1. **Response time (ms)** — unusually slow requests may indicate probing
2. **HTTP status code** — unexpected codes signal errors or blocked attempts  
3. **Flagged status** — binary indicator from pattern matching
4. **Path length** — abnormally long paths suggest injection attempts

Train the model after collecting traffic:
```bash
curl -X POST http://localhost:8000/admin/train-model
```

Analyze a specific identifier:
```bash
curl -X POST http://localhost:8000/admin/analyze/127.0.0.1
```

---

## 🔐 Security Notes

- Change `SECRET_KEY` in `.env` before any deployment
- Protect `/admin/*` endpoints with authentication in production
- Configure Redis with password auth and TLS for production use
- Tune `RATE_LIMIT_PER_MINUTE` and `BLOCK_THRESHOLD` for your traffic patterns

---

## 📊 Live Dashboard

Open `dashboard.html` through a local server to access:

- **Live request log** with flagged rows highlighted in red
- **Abuse events panel** showing violations with counts
- **Request rate chart** updating every 5 seconds
- **Unblock tool** for managing blocked identifiers
- **Auto-refresh** with configurable interval (5s / 10s / 30s)

---

## 📄 License

MIT License — feel free to use this for learning and projects.

---

## 👤 Author

Built as a college project demonstrating API security, distributed systems, and machine learning integration.

> **Swagger UI available at:** `http://localhost:8000/docs`
