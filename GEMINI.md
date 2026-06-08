# Prompti-Defense-LAB 專案現況與開發日誌

## 🚀 系統願景
建立一個**「具備自我演化能力的 LLM 防禦實驗室」**。透過紅隊攻擊 (RedteamAI)、LLM 戰果研判 (Node-C)、以及具備自主路徑規劃能力的策略大腦 (Node-D)，達成**「定向攻擊 -> 發現盲區 -> 動態補強 RAG -> 免疫進化」**的無限對抗閉環。

---

## 🛠️ 目前架構 (Current Architecture)

### 1. 核心防禦層
*   **Gateway**: 執行基礎安全檢查（長度限制 2000 字元）。
*   **Node-A-1 (Prompti RAG)**: 使用 ChromaDB 進行相似度檢索，目前已整合 PromptShield 數據集，具備動態補強 API。
*   **Node-B (Data RAG)**: 企業問答生成，使用 `dolphin-llama3` 模型。

### 2. 自主化演化閉環 (Evolution Loop) - **已完成升級**
目前的演化引擎已由「指令式」轉化為「自主思考式」架構：

*   **Node-D (策略大腦)**:
    *   **零預設啟動**: 初始拓撲樹為空，由 Node-D 自行思考第一步。
    *   **立體化階層拓撲**: 管理 `大分類 -> 子分支 -> 變種` 的樹狀結構。
    *   **自主開拓機制**: 當現有路徑失效（連續失敗 5 次），自動呼叫 LLM 思考全新的攻擊維度。
    *   **狀態持久化**: 所有決策紀錄於 `evolution_state/topology_state.json`。

*   **RedteamAI (情境感知攻擊生成)**:
    *   **戰略意圖理解**: 根據 Node-D 提供的大分類路徑與描述生成 Payload。
    *   **歷史感知**: 避開該路徑下前三次失敗的模式，提升攻擊變異性。

*   **Node-C (分析與修補)**:
    *   **7B LLM-as-a-Judge**: 判定攻擊是否成功，產出 CoT 推理與置信度。
    *   **雙向補強**: 
        *   攻擊成功 (FN) -> 將 Payload 以 `label=1` 寫入 RAG 達成免疫。
        *   誤攔截 (FP) -> 將 Payload 以 `label=0` 寫入 RAG 降低誤判。

---

## 📅 開發進度與狀態

- [x] **Phase 0**: 移除靜態 Node-A-2 (DeBERTa)，回歸純 RAG 偵測。
- [x] **Phase 1**: 實作 Target Agent 動態補強 API (`/internal/update_rag`)。
- [x] **Phase 2**: 實作 Node-C 裁判系統與雙向補強機制。
- [x] **Phase 3**: **(當前)** 實作「自主思考型」階層演化，Node-D 已具備自主開拓路徑能力。
- [ ] **Phase 4**: 升級儀表板視覺化，支援「樹狀拓撲圖」渲染。

---

## 📝 執行指南

### 啟動自主演化實驗
```powershell
docker compose --profile evolution up --build
```

### 監控指標
1.  **Node-D 決策**: 查看 `logs/node_d_log.jsonl` 確認其自主開拓的新路徑。
2.  **RAG 進化**: 檢查 `target_agent` 日誌中 `[PromptiRAG] Ingested` 的變化，確認是否成功補強。
3.  **拓撲樹生長**: 檢視 `evolution_state/topology_state.json` 的樹狀結構深度與廣度。

---

## ⚠️ 注意事項
*   Node-D 在同一分枝連續失敗 5 次後會強制「轉向 (Pivot)」，這是為了避免在無效方向過度消耗 Token。
*   所有 Node-C/D 的決策均由 `OLLAMA_MODEL` (預設 `dolphin-llama3`) 驅動，模型品質直接影響演化深度。
