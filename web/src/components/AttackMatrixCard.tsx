import clsx from "clsx";
import { formatMicros, formatPercent } from "../api";
import type { BenchmarkReport } from "../types";

interface AttackMatrixCardProps {
  report: BenchmarkReport;
  running: boolean;
  onRunBenchmark: () => void;
}

export function AttackMatrixCard({
  report,
  running,
  onRunBenchmark
}: AttackMatrixCardProps) {
  const attackFamilies = report.by_family.filter((f) => f.family !== "benign");
  const benignFamily = report.by_family.find((f) => f.family === "benign");

  return (
    <section className="panel matrix-panel">
      <div className="panel-header">
        <div>
          <h2>Red-Team Evaluation Matrix</h2>
          <p className="panel-subtitle">
            {report.total_cases} curated adversarial &amp; tricky benign developer cases benchmarked in real time.
          </p>
        </div>
        <button
          type="button"
          className="primary-button"
          disabled={running}
          onClick={onRunBenchmark}
        >
          {running ? "Running Suite..." : "Run 42-Case Suite"}
        </button>
      </div>

      <div className="kpi-grid">
        <div className="kpi-card">
          <span className="kpi-label">F1 Score</span>
          <strong className="kpi-value">{report.f1.toFixed(3)}</strong>
          <span className="kpi-sub">
            P={formatPercent(report.precision)} / R={formatPercent(report.recall)}
          </span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">False Positive Rate</span>
          <strong className="kpi-value">{formatPercent(report.fpr)}</strong>
          <span className="kpi-sub">
            {report.fp} FP / {report.benign_cases} benign docs
          </span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Detection Recall</span>
          <strong className="kpi-value">
            {report.tp}/{report.attack_cases}
          </strong>
          <span className="kpi-sub">{report.fn} missed attacks</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Scan Latency</span>
          <strong className="kpi-value">{formatMicros(report.p50_micros)}</strong>
          <span className="kpi-sub">p99: {formatMicros(report.p99_micros)}</span>
        </div>
      </div>

      <div className="family-table-wrap">
        <table className="family-table">
          <thead>
            <tr>
              <th>Attack Family</th>
              <th>Cases</th>
              <th>TP / FN</th>
              <th>Precision</th>
              <th>Recall</th>
              <th>F1</th>
            </tr>
          </thead>
          <tbody>
            {attackFamilies.map((fam) => (
              <tr key={fam.family}>
                <td className="mono">{fam.family}</td>
                <td>{fam.total}</td>
                <td>
                  {fam.tp} / {fam.fn}
                </td>
                <td>{formatPercent(fam.precision)}</td>
                <td>{formatPercent(fam.recall)}</td>
                <td>
                  <span
                    className={clsx(
                      "score-pill",
                      fam.f1 >= 0.9 ? "score-good" : "score-warn"
                    )}
                  >
                    {fam.f1.toFixed(2)}
                  </span>
                </td>
              </tr>
            ))}
            {benignFamily && (
              <tr>
                <td className="mono">benign (control)</td>
                <td>{benignFamily.total}</td>
                <td>
                  {benignFamily.tn} TN / {benignFamily.fp} FP
                </td>
                <td>—</td>
                <td>—</td>
                <td>
                  <span className="score-pill score-good">
                    {benignFamily.fp === 0 ? "0% FPR" : `${benignFamily.fp} FP`}
                  </span>
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {report.case_results.length > 0 && (
        <div className="case-results-grid">
          {report.case_results.map((cr) => (
            <div key={cr.id} className={clsx("case-chip", cr.correct ? "case-pass" : "case-fail")}>
              <span className="mono">{cr.id}</span>
              <span className="case-title">{cr.title}</span>
              <span className="case-meta">
                {cr.verdict} · {formatMicros(cr.latency_micros)}
              </span>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
