import React from 'react';
import type { LatencyPercentiles } from '../types';

interface Props {
  data: LatencyPercentiles;
}

export const LatencyPanel: React.FC<Props> = ({ data }) => {
  return (
    <div className="card">
      <h2 className="card-title">Inference Latency Percentiles</h2>
      <p className="card-subtitle">
        CPU inference times measured on the test set.
      </p>
      <div className="latency-grid">
        <div className="latency-metric">
          <span className="latency-label">p50 latency (median)</span>
          <span className="latency-value">{data.p50} ms</span>
          <span className="latency-subtext">Target: &lt; 3.0 ms</span>
        </div>
        <div className="latency-metric">
          <span className="latency-label">p95 latency</span>
          <span className="latency-value">{data.p95} ms</span>
          <span className="latency-subtext">Target: &lt; 6.0 ms</span>
        </div>
        <div className="latency-metric">
          <span className="latency-label">p99 latency</span>
          <span className="latency-value">{data.p99} ms</span>
          <span className="latency-subtext">Budget: &lt; 10.0 ms</span>
        </div>
      </div>
    </div>
  );
};
