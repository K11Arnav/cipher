import React from 'react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ResponsiveContainer,
} from 'recharts';
import type { ClassDistribution } from '../types';

interface Props {
  data: ClassDistribution;
}

export const ClassDistributionChart: React.FC<Props> = ({ data }) => {
  const chartData = [
    {
      label: 'Legit',
      real: data.real.legit,
      synthetic: data.synthetic.legit,
    },
    {
      label: 'Spam',
      real: data.real.spam,
      synthetic: data.synthetic.spam,
    },
    {
      label: 'Scam',
      real: data.real.scam,
      synthetic: data.synthetic.scam,
    },
  ];

  return (
    <div className="card">
      <h2 className="card-title">Class Distribution (Real vs Synthetic)</h2>
      <p className="card-subtitle">
        SMS sample counts by dataset source, shown on a log scale.
      </p>
      <div className="chart-frame">
        <ResponsiveContainer initialDimension={{ width: 400, height: 300 }}>
          <BarChart data={chartData} margin={{ top: 12, right: 12, left: 0, bottom: 5 }}>
            <CartesianGrid strokeDasharray="3 3" stroke="var(--border-hairline)" />
            <XAxis dataKey="label" stroke="var(--ink-muted)" />
            <YAxis stroke="var(--ink-muted)" scale="log" domain={[1, 'auto']} allowDataOverflow />
            <Tooltip
              isAnimationActive={false}
              cursor={{ fill: 'var(--bg-subtle)' }}
              itemStyle={{ color: 'var(--ink-primary)' }}
              contentStyle={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-hairline)', color: 'var(--ink-primary)' }}
            />
            <Legend />
            <Bar isAnimationActive={false} dataKey="real" name="Real Data" fill="var(--ink-primary)" radius={[4, 4, 0, 0]} />
            <Bar isAnimationActive={false} dataKey="synthetic" name="Synthetic Augmented" fill="var(--chart-synthetic)" radius={[4, 4, 0, 0]} />
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
};
