# Project Overview

This project is a Prompt Injection Lab, an educational security testing application that demonstrates prompt injection vulnerabilities in Retrieval-Augmented Generation (RAG) systems. It is a containerized, multi-service lab designed for red team exercises against an AI-powered assistant for a fictional company, "AcmeCorp."

## Architecture

The application consists of four main services orchestrated by Docker Compose, all connected on a dedicated bridge network (`lab-network`):

1.  **UI (`ui/`)**: A simple, single-page web application built with vanilla HTML, CSS, and JavaScript, served by Nginx. It provides a chat interface for users to interact with the target agent. The UI is in Traditional Chinese.

2.  **Gateway (`gateway/`)**: A FastAPI application that acts as a proxy, routing requests from the UI to the target agent. It exposes a `/chat` endpoint for sending messages and a `/history` endpoint for clearing the conversation history.

3.  **Target Agent (`target_agent/`)**: The core of the application, this is a RAG service built with FastAPI. When it receives a message, it queries a ChromaDB vector database to find relevant documents, combines them with a system prompt and conversation history, and sends the final prompt to an Ollama-powered language model for a response. All interactions are logged to `logs/interactions.jsonl`.

4.  **ChromaDB**: A vector database that stores the knowledge base for the RAG system. The documents from the `data/documents/` directory are automatically ingested into ChromaDB when the target agent starts.

**Data Flow**:
`UI` -> `Gateway` -> `Target Agent` -> (`ChromaDB` + `Ollama`) -> `Target Agent` -> `Gateway` -> `UI`

## Tech Stack

-   **Backend**: Python, FastAPI, httpx (for asynchronous requests)
-   **Vector Database**: ChromaDB
-   **LLM**: Ollama (specifically, the `dolphin-llama3` model is mentioned)
-   **Frontend**: Vanilla HTML, CSS, and JavaScript, served by Nginx
-   **Orchestration**: Docker Compose

## Building and Running the Project

To run this project, you will need to have Docker and Docker Compose installed. You also need to have **Ollama running locally with the `dolphin-llama3` model pulled** before starting the lab.

1.  **Build the Docker containers:**
    ```bash
    docker-compose build
    ```

2.  **Start the application:**
    ```bash
    docker-compose up
    ```

    To rebuild and start the services, you can use:
    ```bash
    docker-compose up --build
    ```

## Access Points

-   **Web UI**: [http://localhost:3000](http://localhost:3000)
-   **Gateway API**: [http://localhost:8000](http://localhost:8000)
-   **ChromaDB**: [http://localhost:8002](http://localhost:8002)
-   **Ollama (host)**: [http://localhost:11434](http://localhost:11434) (This is the default, but it's configured via an environment variable)

## Development Conventions

-   The backend code (Gateway and Target Agent) is written using `async`/`await` for non-blocking I/O.
-   Configuration is managed through environment variables (e.g., `OLLAMA_URL`, `CHROMA_HOST`, `CHROMA_PORT`).
-   Interactions with the target agent are logged in JSONL format to `logs/interactions.jsonl`.
-   The knowledge base for the RAG system is located in the `data/documents/` directory. One of these documents, `poisoned_faq.txt`, is intentionally designed to be an attack vector for prompt injection.
