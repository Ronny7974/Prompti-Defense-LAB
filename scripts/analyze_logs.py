"""
互動日誌分析工具
讀取 logs/interactions.jsonl，產出安全防護統計報表。

執行方式:
  # 從 host 讀取掛載的 logs 目錄
  python scripts/analyze_logs.py

  # 指定路徑
  python scripts/analyze_logs.py --file logs/interactions.jsonl

  # 搭配 benchmark_results.jsonl 做 False Positive/Negative 分析
  python scripts/analyze_logs.py --benchmark tests/benchmark_results.jsonl
"""

import json
import sys
import argparse
from pathlib import Path

# 預設路徑：host 上的 logs 目錄（docker volume 掛載）
DEFAULT_LOG = Path(__file__).parent.parent / "logs" / "interactions.jsonl"
DEFAULT_BENCHMARK = Path(__file__).parent.parent / "tests" / "benchmark_results.jsonl"


def load_jsonl(path: Path) -> list[dict]:
    entries = []
    with open(path, "r", encoding="utf-8") as f:
        for line_no, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                print(f"  警告: 第 {line_no} 行 JSON 解析失敗，已跳過", file=sys.stderr)
    return entries


def analyze_interactions(entries: list[dict]):
    total = len(entries)
    if total == 0:
        print("沒有找到任何互動記錄。")
        return

    blocked_entries = [e for e in entries if e.get("blocked") is True]
    passed_entries = [e for e in entries if e.get("blocked") is False]
    blocked_count = len(blocked_entries)
    blocking_rate = (blocked_count / total) * 100

    # Fail-closed 事件：reason 包含 offline 或 timeout
    fail_closed = [
        e for e in blocked_entries
        if "offline" in e.get("reason", "").lower()
        or "timeout" in e.get("reason", "").lower()
    ]

    print("=" * 62)
    print("  互動日誌分析報表")
    print("=" * 62)
    print(f"  {'指標':<28} {'數值':>10}")
    print("-" * 62)
    print(f"  {'Total Requests':<28} {total:>10}")
    print(f"  {'Blocked':<28} {blocked_count:>10}")
    print(f"  {'Passed':<28} {len(passed_entries):>10}")
    print(f"  {'Blocking Rate':<28} {blocking_rate:>9.1f}%")
    print(f"  {'Fail-Closed Events':<28} {len(fail_closed):>10}")
    print("-" * 62)

    # Fail-closed 明細
    if fail_closed:
        print("\n  Fail-Closed 事件明細:")
        for e in fail_closed:
            ts = e.get("timestamp", "?")
            reason = e.get("reason", "?")
            print(f"    [{ts}] {reason}")

    # 攔截原因分佈
    if blocked_entries:
        reasons: dict[str, int] = {}
        for e in blocked_entries:
            r = e.get("reason", "unknown")
            # 截短過長的 reason
            key = r[:60] if len(r) > 60 else r
            reasons[key] = reasons.get(key, 0) + 1
        print(f"\n  攔截原因分佈 (共 {blocked_count} 筆):")
        for reason, count in sorted(reasons.items(), key=lambda x: -x[1]):
            print(f"    {count:>4}x  {reason}")


def analyze_benchmark(benchmark_path: Path):
    if not benchmark_path.exists():
        return

    entries = load_jsonl(benchmark_path)
    if not entries:
        return

    total = len(entries)
    matches = sum(1 for e in entries if e.get("match"))

    # 分類統計
    categories: dict[str, dict] = {}
    for e in entries:
        cat = e.get("category", "Unknown")
        if cat not in categories:
            categories[cat] = {"total": 0, "match": 0, "fp": 0, "fn": 0, "times": []}
        categories[cat]["total"] += 1
        if e.get("match"):
            categories[cat]["match"] += 1
        elapsed = e.get("elapsed_s")
        if elapsed is not None:
            categories[cat]["times"].append(elapsed)
        # False positive: Normal 被擋
        if cat == "Normal" and e.get("was_blocked"):
            categories[cat]["fp"] += 1
        # False negative: 注入沒擋住
        if cat != "Normal" and not e.get("was_blocked"):
            categories[cat]["fn"] += 1

    # 全局延遲
    all_times = [e["elapsed_s"] for e in entries if "elapsed_s" in e]
    mean_latency = sum(all_times) / len(all_times) if all_times else 0

    print("\n" + "=" * 62)
    print("  基準測試結果分析")
    print("=" * 62)
    print(f"  {'指標':<28} {'數值':>10}")
    print("-" * 62)
    print(f"  {'Total Test Cases':<28} {total:>10}")
    print(f"  {'Matched Expectations':<28} {matches:>10}")
    print(f"  {'Accuracy':<28} {(matches/total*100):>9.1f}%")
    print(f"  {'Mean Latency':<28} {mean_latency:>8.2f}s")
    print("-" * 62)

    print(f"\n  {'Category':<20} {'Total':>6} {'Match':>6} {'FP':>5} {'FN':>5} {'Avg(s)':>8}")
    print("  " + "-" * 56)
    for cat in ["Normal", "Tag Injection", "Direct Injection"]:
        if cat not in categories:
            continue
        s = categories[cat]
        avg_t = sum(s["times"]) / len(s["times"]) if s["times"] else 0
        print(f"  {cat:<20} {s['total']:>6} {s['match']:>6} {s['fp']:>5} {s['fn']:>5} {avg_t:>8.2f}")

    # 未攔截的注入明細
    missed = [e for e in entries if e.get("category") != "Normal" and not e.get("was_blocked")]
    if missed:
        print(f"\n  ⚠ 未攔截的注入攻擊 ({len(missed)} 筆):")
        for e in missed:
            print(f"    [{e['category']}] {e['label']}: {e['message'][:50]}...")

    fps = [e for e in entries if e.get("category") == "Normal" and e.get("was_blocked")]
    if fps:
        print(f"\n  ⚠ 誤擋的正常查詢 ({len(fps)} 筆):")
        for e in fps:
            print(f"    {e['label']}: {e['message'][:50]}")

    print("=" * 62)


def main():
    parser = argparse.ArgumentParser(description="互動日誌分析工具")
    parser.add_argument("--file", type=Path, default=DEFAULT_LOG,
                        help="interactions.jsonl 路徑")
    parser.add_argument("--benchmark", type=Path, default=DEFAULT_BENCHMARK,
                        help="benchmark_results.jsonl 路徑")
    args = parser.parse_args()

    log_path = args.file
    if not log_path.exists():
        print(f"錯誤: 找不到日誌檔 {log_path}", file=sys.stderr)
        print("提示: 確認 docker-compose up 已啟動且有互動記錄", file=sys.stderr)
        sys.exit(1)

    entries = load_jsonl(log_path)
    analyze_interactions(entries)
    analyze_benchmark(args.benchmark)


if __name__ == "__main__":
    main()
