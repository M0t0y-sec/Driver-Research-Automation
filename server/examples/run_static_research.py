"""Run the static research pipeline against a driver with the mock LLM.

Usage (from ``server/``)::

    python examples/run_static_research.py C:\\Windows\\System32\\drivers\\beep.sys

The run uses temporary storage and the deterministic mock LLM, so it needs
no API key and no VM, and leaves no files behind. It prints a JSON summary
followed by any hypotheses and findings the pipeline produced.
"""

import argparse
import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

_SERVER_ROOT = Path(__file__).resolve().parents[1]
if str(_SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(_SERVER_ROOT))


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the DRA static research pipeline on a .sys driver."
    )
    parser.add_argument("driver", help="path to a .sys file")
    return parser.parse_args()


def main() -> int:
    args = _parse_args()
    driver = Path(args.driver).expanduser().resolve()
    if not driver.is_file():
        print(f"driver not found: {driver}", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(prefix="dra-static-demo-") as tmp:
        os.environ["DRA_DATA_DIR"] = str(Path(tmp) / "data")
        os.environ["DRA_ARTIFACTS_DIR"] = str(Path(tmp) / "artefacts")
        os.environ["DRA_LLM_PROVIDER"] = "mock"
        os.environ["DRA_LAB_PROVIDER"] = "mock"

        from dra.agents._ops import build_ops
        from dra.config import SETTINGS
        from dra.graph.main_graph import build_research_graph
        from dra.storage.filesystem import ProjectStore

        project_id = "PRJ-STATIC-DEMO"
        ProjectStore(SETTINGS.projects_dir).add(
            {
                "id": project_id,
                "name": f"static demo: {driver.name}",
                "authorized_use": True,
                "authorization_ref": "local demonstration",
            }
        )

        ops = build_ops()
        graph = build_research_graph(ops)
        state = asyncio.run(
            graph.run(
                project_id=project_id,
                target_id="TGT-STATIC-DEMO",
                target_path=str(driver),
                research_id="RES-STATIC-DEMO",
            )
        )

        summary = {
            "driver": str(driver),
            "status": state.get("status"),
            "observations": len(state.get("observation_ids", [])),
            "hypotheses": len(state.get("hypothesis_ids", [])),
            "hypotheses_rejected": len(state.get("hypothesis_rejected", [])),
            "evidence": len(state.get("evidence_ids", [])),
            "qa_reviews": len(state.get("qa_review_ids", [])),
            "findings": len(state.get("finding_ids", [])),
        }
        print(json.dumps(summary, indent=2, ensure_ascii=False))

        for hid in state.get("hypothesis_ids", []):
            hypothesis = ops.hypotheses.get(hid)
            if hypothesis is not None:
                print(f"hypothesis {hypothesis.id}: {hypothesis.description}")
        for fid in state.get("finding_ids", []):
            finding = ops.findings.get(fid)
            if finding is not None:
                print(
                    f"finding {finding.id}: {finding.title} "
                    f"(qa={finding.qa_status}, status={finding.status.value})"
                )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
