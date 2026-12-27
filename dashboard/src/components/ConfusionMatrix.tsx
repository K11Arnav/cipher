import type { ConfusionMatrixData } from '../types';

interface Props {
  data: ConfusionMatrixData;
}

export function ConfusionMatrix({ data }: Props) {
  const { labels, matrix } = data;

  return (
    <section className="card">
      <h2 className="card-title">Ensemble Confusion Matrix</h2>
      <p className="card-subtitle">Actual and predicted classes on the real-only holdout test set.</p>
      <div className="table-container">
        <table className="confusion-matrix-table">
          <thead>
            <tr>
              <th scope="col">Actual / Predicted</th>
              {labels.map((label) => <th key={label} scope="col">{label}</th>)}
            </tr>
          </thead>
          <tbody>
            {labels.map((label, row) => (
              <tr key={label}>
                <th scope="row">{label}</th>
                {labels.map((predicted, column) => {
                  const count = matrix[row][column];
                  const tone = count === 0 ? 'zero' : row === column ? 'match' : 'error';
                  return <td key={predicted} className={`matrix-cell matrix-${tone}`}>{count}</td>;
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
