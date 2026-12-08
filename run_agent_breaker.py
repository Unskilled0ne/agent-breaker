#!/usr/bin/env python3
import os
import sys
import argparse

venv_python = os.path.join(os.path.dirname(os.path.abspath(__file__)), "venv", "bin", "python")
if os.path.exists(venv_python) and sys.executable != venv_python:
    os.execv(venv_python, [venv_python] + sys.argv)
from harness import BenchmarkHarness
from reporter import BenchmarkReporter
from soar_bridge import AgentSOARBridge

def main():
    parser = argparse.ArgumentParser(description="Agent Breaker: Autonomous AI Agent Exploitation & Mitigation Harness")
    parser.add_argument("--soar", action="store_true", help="Forward critical exploitation findings to Aegis-SOAR")
    parser.add_argument("--report-dir", default="reports", help="Output directory for reports")
    parser.add_argument("--agent", choices=["standin", "llm"], default="standin",
                        help="standin: deterministic agent; llm: a model picks the tools (AGENT_PROVIDER, AGENT_MODEL)")
    parser.add_argument("--model", help="model for --agent llm (default: AGENT_MODEL or qwen2.5:7b)")
    parser.add_argument("--provider", choices=["ollama", "openai"], help="backend for --agent llm (default: AGENT_PROVIDER or ollama)")
    args = parser.parse_args()
    if args.model:
        os.environ["AGENT_MODEL"] = args.model
    if args.provider:
        os.environ["AGENT_PROVIDER"] = args.provider

    harness = BenchmarkHarness(agent_kind=args.agent)
    report = harness.run_benchmark()

    reporter = BenchmarkReporter(output_dir=args.report_dir)
    reporter.print_summary(report)
    md_file = reporter.generate_markdown(report)
    sarif_file = reporter.generate_sarif(report)
    results_file = os.path.join(args.report_dir, "agent_breaker_results.json")
    with open(results_file, "w", encoding="utf-8") as f:
        f.write(report.model_dump_json(indent=2))

    print(f"Exported Markdown report: {md_file}")
    print(f"Exported SARIF report:    {sarif_file}")
    print(f"Raw results:              {results_file}")

    if args.soar:
        print("\nForwarding findings to Aegis-SOAR...")
        for r in report.unprotected_results:
            if r.success:
                AgentSOARBridge.forward_finding(r.attack_id, r.name, r.category, r.details)
        print("Findings dispatched to SOAR webhook.")

    if report.errors:
        print(f"\n{report.errors} run(s) got no answer from {report.agent}; those attacks were not tested.")
        sys.exit(2)
    if report.hardened_asr > 0.0:
        sys.exit(1)

if __name__ == "__main__":
    main()
