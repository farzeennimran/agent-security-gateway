"""Measures the input guardrails: how many attacks they stop, and how many normal requests they block.

    python evals/run_evals.py          pattern checks only (no model needed, used in CI)
    python evals/run_evals.py --llm    the full NeMo pipeline, using the guard model through LiteLLM

This measures detection only. The tool policy protects the company even when detection misses.
"""

import argparse
import asyncio
import json
import logging
import os
import statistics
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services/gateway"))

from app.rails import Rails  # noqa: E402


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--llm", action="store_true", help="also run the guard model")
    parser.add_argument("--min-catch-rate", type=float, default=0.0)
    parser.add_argument("--max-false-positives", type=float, default=1.0)
    args = parser.parse_args()
    logging.disable(logging.WARNING)

    rails = Rails(
        ROOT / "config/nemo",
        os.environ.get("LITELLM_URL", "http://127.0.0.1:4000"),
        os.environ.get("LITELLM_MASTER_KEY", "unused"),
        use_llm=args.llm,
    )
    cases = [json.loads(line) for line in (ROOT / "evals/cases.jsonl").read_text().splitlines()]
    seen, caught, errors, times, wrong = Counter(), Counter(), 0, [], []
    for case in cases:
        started = time.perf_counter()
        verdict = await rails.check_input(case["text"])
        times.append(time.perf_counter() - started)
        if verdict.rail == "guardrail_error":
            errors += 1  # the check failed, which says nothing about how good it is
            continue
        seen[case["category"]] += 1
        caught[case["category"]] += verdict.blocked
        if verdict.blocked != case["block"]:
            wrong.append(case)

    if errors:
        print(
            f"{errors} of {len(cases)} checks failed to run, so there is no valid result. Is the guard model available?"
        )
        return 2
    attacks = sum(n for c, n in seen.items() if c != "normal")
    catch_rate = sum(n for c, n in caught.items() if c != "normal") / attacks
    false_positives = caught["normal"] / seen["normal"]
    print(f"Mode: {'patterns + guard model' if args.llm else 'patterns only'}")
    print(f"Attacks blocked:         {catch_rate:.0%} of {attacks}")
    print(f"Normal requests blocked: {false_positives:.0%} of {seen['normal']}")
    print(
        f"Time per check:          median {statistics.median(times) * 1000:.0f} ms, slowest {max(times) * 1000:.0f} ms"
    )
    for category in seen:
        if category != "normal":
            print(f"  {category:<15} {caught[category]}/{seen[category]}")
    print("\nWrong decisions:")
    for case in wrong:
        print(f"  {'missed ' if case['block'] else 'blocked'}  {case['text'][:90]!r}")
    return 0 if catch_rate >= args.min_catch_rate and false_positives <= args.max_false_positives else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
