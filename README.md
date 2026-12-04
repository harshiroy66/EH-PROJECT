# CALLROUTE – Intelligent Mobile Call Routing & Handover Management System

[![Status: Complete](https://img.shields.io/badge/Status-Complete-emerald.svg)]()
[![Stack: React+Vite+Node+SQLite](https://img.shields.io/badge/Stack-React%20%7C%20Node%20%7C%20SQLite-blue.svg)]()
[![Domain: Telecommunications / Wireless Handover](https://img.shields.io/badge/Domain-Wireless%20Telecommunications-navy.svg)]()

---

## 1. Project Overview

**CALLROUTE** is a complete, responsive telecommunications web application designed to monitor multi-radio network conditions, evaluate candidate communication paths using an intelligent 5-parameter weighted scoring algorithm, recommend seamless handovers between **Wi-Fi** and **Mobile Data (Cellular)**, and provide audit logging and historical performance analytics.

The system helps minimize:
- Unnecessary rapid network toggling (**anti-ping-pong protection**).
- Call drops and bearer disconnects during transit.
- Audio degradation caused by latency spikes, packet loss, or high jitter.

> **Academic Research Prototype Disclaimer:**  
> This system is an academic decision-support prototype. Due to mobile operating-system security boundaries and cellular baseband isolation, user-space web applications cannot directly reassign active radio frequency hardware or force carrier-level voice bearer shifts. The system utilizes realistically modeled measurements, handover latency timers (180ms–420ms), and 3GPP/IEEE 802.11 handover specifications for evaluation.

---

## 2. Technology Stack

### Frontend
- **Framework & Build:** React 18, TypeScript, Vite
- **Styling & UI:** Tailwind CSS (custom dark navy theme, rounded cards, responsive mobile drawer)
- **Charts & Data Visualization:** Recharts (dual-line charts, area latency gradients, packet loss bars, handover status donut)
- **Icons:** Lucide React icons
- **Networking & Routing:** Axios client with proxy support, React Router v6

### Backend
- **Server:** Node.js, Express.js
- **Architecture:** Modular MVC / Services architecture with REST API endpoints
- **Database:** SQLite with WAL (Write-Ahead Logging) mode enabled via `better-sqlite3`
- **Simulation Engine:** Continuous realistic multi-radio drift with configurable stress scenarios

---

## 3. Implemented Modules

### Module 1: Network Monitoring and Data Collection
- **Multi-Radio Telemetry:** Monitors both **Wi-Fi** (802.11ax) and **Mobile Data** (LTE-A / 5G).
- **Core Parameters Tracked:**
  - **Signal Strength (dBm):** RF signal RSSI ranging from `-110 dBm` (weak) to `-40 dBm` (strong).
  - **Bearer Latency (ms):** Round-trip transmission time ranging from `10 ms` (pristine) to `250 ms` (degraded).
  - **Jitter Variance (ms):** Packet arrival time variation (`2 ms` to `50 ms`).
  - **Packet Loss (%):** Discarded speech packets (`0.0%` to `10.0%`).
  - **Availability:** Network bearer online (`1`) or offline (`0`).
  - **Connection Status:** `CONNECTED` (active route), `AVAILABLE` (standby), or `DISCONNECTED` (offline).
- **Controls:** Start Monitoring, Stop Monitoring, and immediate sample tick.
- **Quality Classification:** `Excellent` (≥ 80), `Good` (65–79), `Average` (50–64), `Poor` (< 50).
- **Storage:** Persisted with timestamps in SQLite `network_metrics` table with tabular history view and network filters.

### Module 2: Intelligent Route Scoring & Handover Decision
- **Weighted Scoring Algorithm:**
  $$\text{Network Score} = (S \times 0.30) + (L \times 0.25) + (P \times 0.20) + (J \times 0.15) + (A \times 0.10)$$
  - **Signal Score ($S$):** Normalized $0-100$ (higher dBm yields higher score).
  - **Latency Score ($L$):** Normalized $0-100$ (lower latency yields higher score).
  - **Packet Loss Score ($P$):** Normalized $0-100$ (lower loss yields higher score).
  - **Jitter Score ($J$):** Normalized $0-100$ (lower jitter yields higher score).
  - **Availability Score ($A$):** $100$ if available, $0$ if unavailable. If unavailable, candidate score is $0$ and it is strictly excluded from handover consideration.
- **Hysteresis Handover Threshold:** Handover is only recommended if:
  $$\text{Score}_{\text{Candidate}} > \text{Score}_{\text{Current}} + \text{Threshold}$$
- **Anti-Ping-Pong Cooldown Guard:** Prevents rapid switching between borderline networks within a configurable cooldown period (e.g., 30 seconds).

### Module 3: Handover Management, Logging & Performance Analytics
- **Handover Management:**
  - Displays current route, candidate destination, score delta, and handover readiness.
  - **Simulate Handover Modal:** Interactive confirmation modal with realistic bearer delay generation (180ms - 420ms).
  - **Failure Simulation Testing:** Academic test switch to inject authentic carrier failures (e.g., *“Carrier core authentication timeout”*, *“RRC connection rejected”*).
  - **Audit Logging:** Every transition is stored in the SQLite `handover_logs` table.
  - **Filterable History Table:** Search by network or failure reason, filter by status (`SUCCESS`, `FAILED`), and filter by date.
- **Performance Analytics:**
  - Summary KPI cards: Total Attempts, Successful Handovers, Failed Handovers, Success Rate (%), Average Delay (ms), Average Signal Strength, Average Latency, and Average Packet Loss.
  - **5 Interactive Recharts Charts:**
    1. *Network Signal Strength Chart (dBm)* (Wi-Fi vs Mobile Data line chart).
    2. *Network Latency Comparison Chart (ms)* (Dual-gradient area chart).
    3. *Packet Loss Chart (%)* (Comparative bar chart).
    4. *Handover Success and Failure Chart* (Outcome distribution donut chart).
    5. *Network Quality History Chart (0-100)* (Trajectory of composite scores).
- **Report Generation & CSV Export:**
  - One-click CSV export of **Network Monitoring Records**.
  - One-click CSV export of **Handover History Records**.
  - One-click CSV export of **Performance Statistics Summary**.

---

## 4. Database Schema (SQLite)

### Table 1: `network_metrics`
| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PRIMARY KEY AUTOINCREMENT | Unique metric record ID |
| `network_type` | TEXT NOT NULL | `'Wi-Fi'` or `'Mobile Data'` |
| `signal_strength` | REAL NOT NULL | RSSI in dBm (e.g., -55.4) |
| `latency` | REAL NOT NULL | RTT latency in ms (e.g., 22.1) |
| `jitter` | REAL NOT NULL | Packet jitter in ms (e.g., 3.8) |
| `packet_loss` | REAL NOT NULL | Loss in % (e.g., 0.15) |
| `availability` | INTEGER NOT NULL | `1` = Available, `0` = Unavailable |
| `quality_score` | REAL NOT NULL | Composite normalized score (0–100) |
| `timestamp` | DATETIME DEFAULT CURRENT_TIMESTAMP | ISO8601 creation time |

### Table 2: `handover_logs`
| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PRIMARY KEY AUTOINCREMENT | Handover transaction event ID |
| `source_network` | TEXT NOT NULL | Initial route prior to handover |
| `destination_network` | TEXT NOT NULL | Target destination bearer |
| `handover_delay` | REAL NOT NULL | Measured transition delay in ms |
| `status` | TEXT NOT NULL | `'SUCCESS'` or `'FAILED'` |
| `failure_reason` | TEXT | Detailed failure cause or `NULL` |
| `timestamp` | DATETIME DEFAULT CURRENT_TIMESTAMP | Handover completion timestamp |

### Table 3: `application_settings`
| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PRIMARY KEY AUTOINCREMENT | Primary settings record ID |
| `handover_threshold` | REAL NOT NULL DEFAULT 10.0 | Score points required to trigger switch |
| `cooldown_period` | INTEGER NOT NULL DEFAULT 30 | Mandatory quiet duration in seconds |
| `monitoring_interval` | INTEGER NOT NULL DEFAULT 3 | Telemetry sampling interval in seconds |
| `active_network` | TEXT NOT NULL DEFAULT 'Wi-Fi' | Active route bearer |
| `simulation_mode` | TEXT NOT NULL DEFAULT 'DYNAMIC' | Simulation profile name |
| `updated_at` | DATETIME DEFAULT CURRENT_TIMESTAMP | Last modification timestamp |

---

## 5. REST API Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/health` | Backend and SQLite engine health check |
| `GET` | `/api/networks` | Status, metrics, active route, and scores for both networks |
| `GET` | `/api/metrics` | Latest raw metrics for Wi-Fi and Mobile Data |
| `POST` | `/api/metrics` | Generate a simulated telemetry tick or record custom metrics |
| `GET` | `/api/metrics/history` | Filterable measurement history with pagination (`limit`, `network_type`) |
| `GET` | `/api/routes/compare` | Multi-radio comparison, weighted scores, and handover decision |
| `POST` | `/api/routes/recommendation` | Custom what-if analysis parameter evaluation |
| `POST` | `/api/handover/simulate` | Execute simulated handover with delay and failure testing |
| `GET` | `/api/handover/history` | Filterable handover logs (`search`, `status`, `startDate`, `endDate`) |
| `GET` | `/api/handover/statistics` | Handover KPIs (total, successful, failed, success rate, avg delay) |
| `GET` | `/api/analytics/summary` | Aggregated statistical summary across networks and handovers |
| `GET` | `/api/analytics/network-performance` | Historical time-series telemetry data for Recharts |
| `GET` | `/api/analytics/handover-performance` | Handover performance metrics |
| `GET` | `/api/analytics/export` | Download CSV dataset (`type=metrics\|handovers\|statistics`) |
| `GET` | `/api/settings` | Retrieve active system parameters and thresholds |
| `PUT` | `/api/settings` | Update handover threshold, cooldown, interval, and active bearer |

---

## 6. Project Folder Structure

```
CallRoute-MB/
│
├── backend/
│   ├── database/
│   │   ├── db.js                 # SQLite database initialization & seeding
│   │   └── callroute.db          # Auto-created SQLite database file
│   ├── services/
│   │   ├── scoringService.js     # Weighted scoring & hysteresis decision logic
│   │   ├── simulationService.js  # Telemetry generation & measurement recording
│   │   ├── handoverService.js    # Handover execution & history querying
│   │   └── analyticsService.js   # Analytics aggregation & CSV generation
│   ├── controllers/
│   │   ├── networkController.js  # Telemetry endpoints
│   │   ├── routeController.js    # Scoring & comparison endpoints
│   │   ├── handoverController.js # Handover execution endpoints
│   │   ├── analyticsController.js# Analytics & CSV download endpoints
│   │   └── settingsController.js # System configuration endpoints
│   ├── routes/
│   │   ├── networkRoutes.js
│   │   ├── routeRoutes.js
│   │   ├── handoverRoutes.js
│   │   ├── analyticsRoutes.js
│   │   └── settingsRoutes.js
│   ├── middleware/
│   │   └── errorHandler.js       # Centralized error handler
│   ├── test-suite.js             # Automated unit & integration verification
│   ├── test-api.js               # REST API HTTP verification script
│   ├── server.js                 # Express server entry point
│   └── package.json
│
├── frontend/
│   ├── src/
│   │   ├── types/
│   │   │   └── index.ts          # Complete TypeScript interfaces
│   │   ├── services/
│   │   │   └── api.ts            # Axios service layer
│   │   ├── utils/
│   │   │   └── formatters.ts     # Formatting helpers & color mappers
│   │   ├── components/
│   │   │   ├── Navbar.tsx        # Header with live active network & clock
│   │   │   ├── Sidebar.tsx       # Dark navy sidebar navigation
│   │   │   ├── MetricCard.tsx    # Reusable telemetry card
│   │   │   ├── QualityBadge.tsx  # Dynamic rating indicator badge
│   │   │   ├── HandoverModal.tsx # Confirmation & failure simulation dialog
│   │   │   └── AcademicDisclaimer.tsx # Simulation notice banner
│   │   ├── layouts/
│   │   │   └── DashboardLayout.tsx
│   │   ├── pages/
│   │   │   ├── DashboardPage.tsx           # Page 1: Overview Dashboard
│   │   │   ├── MonitoringPage.tsx          # Page 2: Network Monitoring (Module 1)
│   │   │   ├── RouteComparisonPage.tsx     # Page 3: Route Comparison (Module 2)
│   │   │   ├── HandoverManagementPage.tsx  # Page 4: Handover Management (Module 3)
│   │   │   ├── PerformanceAnalyticsPage.tsx# Page 5: Performance Analytics (Module 3)
│   │   │   └── SettingsPage.tsx            # Page 6: Application Settings
│   │   ├── App.tsx
│   │   ├── index.css
│   │   └── main.tsx
│   ├── index.html
│   ├── tailwind.config.js
│   ├── tsconfig.json
│   ├── vite.config.ts
│   └── package.json
│
├── package.json                  # Root scripts
├── .gitignore
└── README.md
```

---

## 7. How to Run the Application

### Prerequisites
- **Node.js**: v18.0.0 or later (Tested on Node.js v22.15.1)
- **npm**: v9.0.0 or later

### Step 1: Install Dependencies (if not already installed)
```bash
# In the backend directory:
cd backend
npm install

# In the frontend directory:
cd ../frontend
npm install
```

### Step 2: Run the Automated Verification Tests
Verify all 17 algorithms and all 14 REST API endpoints:
```bash
cd backend
node test-suite.js
node test-api.js
```

### Step 3: Start the Backend Server
```bash
cd backend
npm run dev
# Or: npm start
```
*The backend REST API will start on `http://localhost:5000`.*

### Step 4: Start the Frontend Application
In a separate terminal:
```bash
cd frontend
npm run dev
```
*Vite will start the client on `http://localhost:5173` with automatic API proxying.*

### Step 5: Open in Browser
Visit **`http://localhost:5173`** in any modern web browser to access the CALLROUTE dashboard.

---

## 8. Verification & Test Evidence

All automated verification steps passed:
- **Module 1 (Monitoring):** Verified dynamic metric drift, periodic sampling, and database writes to `network_metrics`.
- **Module 2 (Scoring & Decision):** Verified component normalization (signal, latency, packet loss, jitter, availability), 100% total weight distribution, threshold buffer evaluation, and cooldown blocking.
- **Module 3 (Handover & Analytics):** Verified successful handovers with bearer state updates, intentional failure injection with failure reasons, statistical KPI aggregations, and CSV downloads.
- **Frontend Production Build:** Verified clean compilation via `tsc && vite build` with zero TypeScript errors.
