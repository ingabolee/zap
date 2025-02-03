# ZAP Security Scanner - Automated Web Application Security Pipeline

## Overview

An automated web application security analysis pipeline using OWASP ZAP orchestrated through
Docker Compose. The system integrates ZAP with an AI-powered analysis agent backed by Ollama
and a Redis task queue.

## Problem Statement

Manual security auditing is time-intensive and requires specialized expertise. This pipeline
automates vulnerability discovery and classification with AI-assisted severity analysis.

## Features

- Dockerized, reproducible scanning environment
- OWASP ZAP active and passive scanning
- AI-driven analysis via local Ollama LLM
- Redis-backed task queue
- Streaming real-time findings output
- Automated report generation

## Architecture and Technical Design

Four Docker services: ZAP daemon, Python agent, Ollama inference, Redis broker.
The agent initiates scans via ZAP REST API, collects findings, and persists results.

## Technology Stack

- Containerization: Docker, Docker Compose
- Scanner: OWASP ZAP
- Agent: Python 3
- LLM: Ollama
- Queue: Redis

## Installation Instructions

    git clone <repository-url>
    cd zap
    docker compose up -d

## Project Structure

    zap/
    ├── agent/
    ├── docker-compose.yml
    └── reports/

## Future Improvements

- Web dashboard for scan history
- CI/CD integration for shift-left security

## License

Research use. OWASP ZAP is Apache License 2.0.
