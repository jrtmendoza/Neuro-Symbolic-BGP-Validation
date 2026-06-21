# Neuro-Symbolic Framework for Stateful BGP Validation

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Batfish](https://img.shields.io/badge/Verification-Batfish-orange.svg)](https://github.com/batfish/batfish)

This repository contains the source code, network snapshot templates, and dataset artifacts for the paper: **"Neuro-symbolic Framework for Stateful BGP Validation"** (LCN 2026). 

Our framework addresses **routing policy drift** by combining deterministic formal verification (via Batfish) with the semantic orchestration capabilities of Large Language Models (LLMs) executing a ReAct (Reasoning and Acting) loop. By ingesting public ecosystem ground-truth from **PeeringDB** and **IRR**, the framework autonomously detects and mitigates runtime BGP vulnerabilities—such as the maximum-prefix blindspot—that escape traditional configuration-centric validation engines.

---

## ✨ Features

- **Stateful Max-Prefix Verification:** Cross-references local neighbor peering profiles against real-time PeeringDB `max_prefix` metrics to catch session-drop vulnerabilities before deployment.
- **Routing Policy Drift Detection:** Continuously reconciles localized configurations with evolving global registries and MANRS standards.
- **Autonomous Multi-Step Remediation:** Generates syntax-compliant configuration patches (e.g., prefix-lists, route-maps) using verified feedback loops.
- **Extensible LLM Backend:** Native bindings for OpenAI API, Anthropic Claude, and local open-source models hosted via Ollama.

---
