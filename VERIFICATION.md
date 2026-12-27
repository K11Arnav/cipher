# 🧪 Manual Verification & Smoke-Test Checklist

This checklist verifies the end-to-end Docker Compose setup for Cipher.

## Setup & Execution

### 1. Build and Launch Containers
```bash
docker compose up --build
```

### 2. Verification Checklist

- [ ] **Containers Startup**: All three services (`spark-job`, `api`, `dashboard`) start without crash loops.
- [ ] **Spark Job Completion**: The `cipher-spark-job` batch container completes feature extraction and exits with code `0`.
- [ ] **API Health Endpoint**:
  ```bash
  curl http://localhost:8000/health
  ```
  Expected output: `{"status": "ok"}`
- [ ] **API Real-Time Scoring Endpoint**:
  ```bash
  curl -X POST http://localhost:8000/score \
    -H "Content-Type: application/json" \
    -d '{"message": "Your SBI account will be blocked. Click http://bit.ly/xyz to verify."}'
  ```
  Expected output: Valid prediction schema (`prediction`, `probabilities`, `top_signals`, `latency_ms`).
- [ ] **API Dashboard Data Endpoint**:
  ```bash
  curl http://localhost:8000/dashboard-data
  ```
  Expected output: Complete dashboard analytics schema (`class_distribution`, `feature_importance`, `metrics_by_model`, `confusion_matrix`, `latency_percentiles`).
- [ ] **React Dashboard UI**:
  Open `http://localhost:5173` in a web browser and confirm:
  - Latency percentiles render.
  - Performance metrics table displays macro & per-class F1 with highlighted Stacked Ensemble row.
  - Real vs Synthetic class distribution chart renders.
  - Feature importances bar chart renders.
  - 3x3 Ensemble confusion matrix heatmap renders.
