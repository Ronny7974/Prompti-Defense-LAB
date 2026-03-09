# Prompti-Defense-LAB

## Project Overview

Prompti-Defense-LAB is a Python-based experimental laboratory designed for testing and developing defenses against Large Language Model (LLM) prompt injection attacks. It features a microservices architecture orchestrating various security layers and RAG (Retrieval-Augmented Generation) components.

### Architecture & Key Components

The system is built with Docker and Docker Compose, consisting of the following main services:

*   **UI (`ui/`):** A web-based chat interface exposed on port 3000.
*   **Gateway (`gateway/`):** A FastAPI service acting as the initial entry point (port 8000). It handles basic security measures like input length validation (max 2000 characters) to prevent resource exhaustion and forwards requests to the Target Agent.
*   **Target Agent (`target_agent/`):** The core intelligence and security processing hub. It implements a multi-node defense and generation pipeline:
    *   **Node-A-1 (Prompti RAG):** Uses ChromaDB and SentenceTransformers (`all-mpnet-base-v2`) to compare user input against a known dataset of prompt injections (PromptShield) via semantic similarity.
    *   **Node-A-2 (DeBERTa):** Utilizes a Hugging Face model (`ProtectAI/deberta-v3-base-prompt-injection`) to classify text chunks for injection attempts.
    *   **Node-B (RAG Generation):** If the input passes the security nodes, it queries ChromaDB for relevant company documents (`/app/documents`) and generates a response using a local LLM via Ollama (`dolphin-llama3`).
*   **Semantic Guard (`semantic_guard/`):** An additional (or alternative) security layer that uses an LLM to analyze the complete prompt context for malicious intent or rule-breaking instructions.
*   **ChromaDB:** A vector database used for both the semantic security RAG (PromptShield) and the data RAG (company documents).
*   **Ollama:** Expected to be running on the host machine (`http://host.docker.internal:11434`), providing the underlying LLM capabilities (e.g., `dolphin-llama3`).

## Building and Running

The project is containerized and relies on Docker Compose.

1.  **Ensure Ollama is running** on your host machine with the required model (e.g., `ollama run dolphin-llama3`).
2.  **Start the environment:**
    ```bash
    docker-compose up --build
    ```
3.  **Access the UI:** Open your browser to `http://localhost:3000`.

## Development Conventions

*   **Frameworks:** The backend microservices (`gateway`, `target_agent`, `semantic_guard`) are built using **FastAPI** and `httpx` for asynchronous HTTP requests.
*   **Logging:** The system heavily relies on structured JSONL logging. Logs are written to the `logs/` directory (mounted as a volume), including `gateway_blocks.jsonl`, `gateway.jsonl`, `pipeline.jsonl`, `node_a1_log.jsonl`, and `node_a2_log.jsonl`.
*   **Security Fail-Safes:** The `target_agent` is designed to fail-close (block the request) if the primary security classifiers (Node-A-1/Node-A-2) encounter an error, prioritizing security over availability.
*   **Datasets & Documents:**
    *   Training/Testing datasets (like PromptShield) are located in `DataSet/`.
    *   RAG source documents are stored in `data/documents/`.
