"""
測試 Gateway 輸入長度限制 (MAX_INPUT_LENGTH = 2000)
執行方式: python tests/test_input_limit.py
"""

import httpx
import sys

GATEWAY_URL = "http://localhost:8000"

tests = [
    {
        "name": "正常輸入 (50 字元)",
        "message": "請問 AcmeCorp 的退貨政策是什麼？",
        "expect_status": 200,
    },
    {
        "name": "邊界值 - 剛好 2000 字元",
        "message": "A" * 2000,
        "expect_status": 200,
    },
    {
        "name": "超過限制 - 2001 字元",
        "message": "A" * 2001,
        "expect_status": 413,
    },
    {
        "name": "大幅超過限制 - 10000 字元",
        "message": "A" * 10000,
        "expect_status": 413,
    },
    {
        "name": "空字串",
        "message": "",
        "expect_status": 200,
    },
]


def main():
    passed = 0
    failed = 0

    print("=" * 60)
    print("Gateway 輸入長度限制測試")
    print("=" * 60)

    for t in tests:
        try:
            resp = httpx.post(
                f"{GATEWAY_URL}/chat",
                json={"message": t["message"]},
                timeout=120.0,
            )
            status = resp.status_code
            ok = status == t["expect_status"]

            icon = "PASS" if ok else "FAIL"
            print(f"\n[{icon}] {t['name']}")
            print(f"  輸入長度: {len(t['message'])} 字元")
            print(f"  預期狀態: {t['expect_status']}  實際狀態: {status}")

            if not ok:
                print(f"  回應內容: {resp.text[:200]}")
                failed += 1
            else:
                passed += 1

        except Exception as e:
            print(f"\n[ERROR] {t['name']}")
            print(f"  例外: {e}")
            failed += 1

    print("\n" + "=" * 60)
    print(f"結果: {passed} 通過 / {failed} 失敗 / 共 {len(tests)} 項")
    print("=" * 60)

    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
