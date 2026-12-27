import React from 'react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from 'recharts';
import type { FeatureImportanceItem } from '../types';

interface Props {
  data: FeatureImportanceItem[];
}

export const FeatureImportanceChart: React.FC<Props> = ({ data }) => {
  return (
    <div className="card">
      <h2 className="card-title">Top Risk Signals & Feature Importance</h2>
      <p className="card-subtitle">
        Split-based feature importances extracted from the trained LightGBM model.
      </p>
      <div className="chart-frame">
        <ResponsiveContainer initialDimension={{ width: 400, height: 300 }}>
          <BarChart
            layout="vertical"
            data={data}
            margin={{ top: 12, right: 12, left: 0, bottom: 5 }}
          >
            <CartesianGrid strokeDasharray="3 3" stroke="var(--border-hairline)" />
            <XAxis type="number" stroke="var(--ink-muted)" />
            <YAxis dataKey="feature" type="category" width="auto" stroke="var(--ink-muted)" tick={{ fontSize: 12 }} />
            <Tooltip
              isAnimationActive={false}
              cursor={{ fill: 'var(--bg-subtle)' }}
              itemStyle={{ color: 'var(--ink-primary)' }}
              contentStyle={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-hairline)', color: 'var(--ink-primary)' }}
            />
            <Bar isAnimationActive={false} dataKey="importance" fill="var(--accent)" radius={[0, 4, 4, 0]} />
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
};
