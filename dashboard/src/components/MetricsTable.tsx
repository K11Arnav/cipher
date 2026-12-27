import React from 'react';
import type { MetricsByModel } from '../types';

interface Props {
  data: MetricsByModel;
}

export const MetricsTable: React.FC<Props> = ({ data }) => {
  const models = [
    { key: 'baseline', label: 'Logistic Regression Baseline' },
    { key: 'lightgbm', label: 'LightGBM Model' },
    { key: 'fasttext', label: 'FastText Text Model' },
    { key: 'ensemble', label: 'Stacked Ensemble Meta-Learner (Final)' },
  ] as const;

  return (
    <div className="card">
      <h2 className="card-title">Model Performance Metrics (Real-Only Holdout Test Set)</h2>
      <p className="card-subtitle">
        Comparison of Macro F1 and per-class F1 scores evaluated strictly on real holdout test data.
      </p>
      <div className="table-container">
        <table className="metrics-table">
          <thead>
            <tr>
              <th scope="col">Model architecture</th>
              <th scope="col">Macro F1</th>
              <th scope="col">Legit F1</th>
              <th scope="col">Spam F1</th>
              <th scope="col">Scam F1</th>
            </tr>
          </thead>
          <tbody>
            {models.map(({ key, label }) => {
              const m = data[key];
              const isEnsemble = key === 'ensemble';
              return (
                <tr key={key} className={isEnsemble ? 'highlighted-row' : ''}>
                  <th scope="row">{label}</th>
                  <td className="font-bold">{(m.macro_f1 * 100).toFixed(2)}%</td>
                  <td>{(m.legit_f1 * 100).toFixed(2)}%</td>
                  <td>{(m.spam_f1 * 100).toFixed(2)}%</td>
                  <td>{(m.scam_f1 * 100).toFixed(2)}%</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
};
