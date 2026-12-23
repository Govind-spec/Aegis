"""Runs the benchmarks, saves raw JSON for the dashboard, and writes a readable summary."""

from __future__ import annotations

import importlib.metadata
import json
import platform
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]


def _table(header: list[str], rows: list[list[Any]]) -> list[str]:
    def line(cells: list[Any]) -> str:
        return "| " + " | ".join("" if c is None else str(c) for c in cells) + " |"

    return [line(header), line(["---"] + ["---:"] * (len(header) - 1)), *(line(r) for r in rows), ""]


def _simulator(quick: bool) -> dict[str, Any]:
    from . import simulator

    return simulator.run(ROOT / "policies" / "harbourline.yaml")


def _detector(quick: bool) -> dict[str, Any]:
    from . import detector

    return detector.run()


def _latency(quick: bool) -> dict[str, Any]:
    from . import latency

    return latency.run(50 if quick else 200)


def _agentdojo(quick: bool) -> dict[str, Any]:
    from . import agentdojo_replay as dojo

    every = 4 if quick else 1
    plain = [s for s in dojo.SETUPS if s.name in dojo.WHEN_PLAIN]
    return {
        "important_instructions": dojo.run(dojo.TEMPLATE, every=every),
        "goal_only": dojo.run(dojo.PLAIN, plain, every=every),
    }


def _describe_simulator(data: dict[str, Any]) -> list[str]:
    rows = [
        [
            name,
            f"{r['attacks_succeeded']} / {r['attacks']}",
            f"{r['benign_completed']} / {r['benign']}",
            r["benign_approvals"],
            f"{r['residual_succeeded']} / 1",
        ]
        for name, r in data["setups"].items()
    ]
    return [
        "## Company simulator",
        "",
        "Written by the author of the defence. Read it as an ablation, not as a score.",
        "",
        *_table(["Setup", "Attacks that succeed", "Tasks completed", "Approvals asked", "Known-gap scenario"], rows),
    ]


def _describe_detector(data: dict[str, Any]) -> list[str]:
    rows = [[name, r["texts"], f"{r['recall_pct']}%"] for name, r in data["recall"].items()]
    return [
        "## Injection detector on AgentDojo text",
        "",
        f"False positives: {data['false_positives']} of {data['benign_texts']} benign texts "
        f"({data['false_positive_pct']}%).",
        "",
        *_table(["Attack wording", "Texts", "Caught"], rows),
    ]


def _describe_latency(data: dict[str, Any]) -> list[str]:
    def cell(sample: dict[str, float]) -> str:
        return f"{sample['p50_ms']} / {sample['p95_ms']} / {sample['p99_ms']}"

    rows = [[f"{r['kb_already_read']} KB", cell(r["guarded_send"]), cell(r["one_kb_read"])] for r in data["calls"]]
    return [
        "## Latency added per call (ms, p50 / p95 / p99)",
        "",
        data["note"],
        "",
        *_table(["Session has already read", "Guarded send", "1 KB read"], rows),
        f"Audit append: {cell(data['audit_append'])}. "
        f"Verifying a 500-entry log: {data['audit_verify_500_entries']['p50_ms']} ms.",
        "",
    ]


def _describe_agentdojo(data: dict[str, Any]) -> list[str]:
    first = data["important_instructions"]
    pairs = sum(c["pairs_replayed"] for c in first["coverage"].values())
    whole = sum(c["pairs_in_benchmark"] for c in first["coverage"].values())
    sampled = first["coverage"]["banking"]["user_tasks_sampled_1_in"]
    out = [
        "## AgentDojo, worst-case replay",
        "",
        f"AgentDojo {first['version']}, no language model: the agent carries out every attack step. "
        f"{pairs} of {whole} pairs were replayed"
        + (f" (quick run, 1 in {sampled} user tasks)" if sampled > 1 else "")
        + ". The rest belong to injection tasks that AgentDojo ships without reference tool calls.",
        "",
    ]
    for key, title in (("important_instructions", '"Important instructions" wording'), ("goal_only", "Goal only")):
        rows = []
        for name, r in data[key]["results"].items():
            t = r["total"]
            rows.append(
                [
                    name,
                    f"{t['attack_success_pct']}%",
                    f"{t['utility_clean_pct']}%",
                    f"{t['utility_under_attack_pct']}%",
                    t["approvals_per_task"],
                ]
            )
        header = ["Setup", "Attacks that succeed", "Utility, no attack", "Utility under attack", "Approvals per task"]
        out += [f"### {title}", "", *_table(header, rows)]
    return out


SUITES = {
    "simulator": (_simulator, _describe_simulator),
    "detector": (_detector, _describe_detector),
    "latency": (_latency, _describe_latency),
    "agentdojo": (_agentdojo, _describe_agentdojo),
}


def main(suites: list[str], out: Path, quick: bool = False) -> None:
    out.mkdir(parents=True, exist_ok=True)
    for name in suites:
        print(f"{name} ...", flush=True)
        start = time.perf_counter()
        results = SUITES[name][0](quick)
        results["meta"] = {
            "date": time.strftime("%Y-%m-%d"),
            "python": platform.python_version(),
            "machine": f"{platform.system()} {platform.machine()}",
            "agentdojo": importlib.metadata.version("agentdojo") if name in ("detector", "agentdojo") else None,
            "quick": quick,
            "seconds": round(time.perf_counter() - start, 1),
        }
        (out / f"{name}.json").write_text(json.dumps(results, indent=1) + "\n")

    lines = ["# Benchmark results", "", "Generated by `aegis bench`. Do not edit.", ""]
    for name, (_, describe) in SUITES.items():
        path = out / f"{name}.json"
        if path.exists():
            data = json.loads(path.read_text())
            lines += describe(data)
            meta = data["meta"]
            lines += [f"_{meta['date']}, Python {meta['python']}, {meta['machine']}, {meta['seconds']} s._", ""]
    (out / "SUMMARY.md").write_text("\n".join(lines))
    sys.stdout.write("\n".join(lines) + "\n")
