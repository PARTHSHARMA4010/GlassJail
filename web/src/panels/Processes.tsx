import { useState } from "react";
import type { Program, ProcessNode } from "../types";
import { formatArgv } from "../format";

interface Props {
  tree: ProcessNode[];
  programs: Program[];
  runs: number;
  lookups: number;
}

const COLLAPSED_PROGRAMS = 8;

export function Processes({ tree, programs, runs, lookups }: Props) {
  const [showAllPrograms, setShowAllPrograms] = useState(false);
  const visible = showAllPrograms ? programs : programs.slice(0, COLLAPSED_PROGRAMS);
  const maxRuns = programs.reduce((m, p) => Math.max(m, p.runs), 1);

  return (
    <section className="panel">
      <div className="panel-head">
        <h2>Programs</h2>
        <span className="panel-count">
          {runs} run{runs === 1 ? "" : "s"} of {programs.length}
          {lookups > 0 && <span title="paths that did not exist, such as PATH searches"> · {lookups} lookups</span>}
        </span>
      </div>

      {programs.length === 0 ? (
        <p className="empty">Nothing ran.</p>
      ) : (
        <>
          <ul className="program-list">
            {visible.map((p) => (
              <li key={p.path}>
                <span className="program-bar" style={{ width: `${(p.runs / maxRuns) * 100}%` }} aria-hidden="true" />
                <span className="program-runs">{p.runs}</span>
                <span className="program-path mono" title={p.path}>
                  {p.path}
                </span>
              </li>
            ))}
          </ul>
          {programs.length > COLLAPSED_PROGRAMS && (
            <button type="button" className="more" onClick={() => setShowAllPrograms((v) => !v)}>
              {showAllPrograms ? "Show fewer" : `Show all ${programs.length}`}
            </button>
          )}
        </>
      )}

      {tree.length > 0 && (
        <>
          <h3 className="subhead">Process tree</h3>
          <ul className="tree">
            {tree.map((node) => (
              <TreeNode node={node} key={node.pid} />
            ))}
          </ul>
        </>
      )}
    </section>
  );
}

function TreeNode({ node }: { node: ProcessNode }) {
  const label = formatArgv(node.argv) || node.path;
  return (
    <li>
      <div className="tree-row">
        <span className="tree-pid">{node.pid}</span>
        <span className="tree-cmd mono" title={label}>
          {label}
        </span>
      </div>
      {node.children && node.children.length > 0 && (
        <ul>
          {node.children.map((child) => (
            <TreeNode node={child} key={child.pid} />
          ))}
        </ul>
      )}
    </li>
  );
}
