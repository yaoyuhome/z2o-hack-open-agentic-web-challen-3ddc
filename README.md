# CivicMesh — Open Agentic Web Access & Verification Engine

Built for the **[Open Agentic Web Challenge](https://cognizant-agenticweb.devpost.com/)** (`Machine Learning/AI`, `Web`, `Social Good`).

## Problem
Public-interest web services—emergency shelters, SNAP/WIC nutrition benefits, and sliding-scale community clinics—are fragmented across hundreds of portals that are difficult for citizens to navigate and unsafe for unconstrained autonomous web agents. Without open capability manifests and policy guardrails, web agents risk leaking sensitive PII, interacting with unverified phishing domains, or submitting forms without explicit human consent.

## Solution
**CivicMesh** is a lightweight, open-source **Agentic Web Discovery, Policy Verification & Audit Engine** designed for public-good web workflows:
- **Open Capability Discovery (`CivicRegistry`)**: Indexes standardized `agent-manifest.json` civic web nodes and ranks capabilities by intent overlap, provenance, and WCAG accessibility level.
- **Deterministic Safety & Trust Guard (`PolicyGuard`)**: Scores every candidate action (0–100), blocks unverified domains, strips/blocks accidental PII (SSN, credit cards, email addresses) in queries, and enforces human-in-the-loop consent for all mutating `SUBMIT` actions.
- **Tamper-Evident Audit Chain (`AgenticOrchestrator`)**: Emits a SHA-256 hash-chained audit trail for every discovered, blocked, approved, or rejected action.
- **Interactive Dark-Mode Live Web Demo (`index.html`)**: Zero-dependency browser sandbox to test real social-good scenarios, toggle safety policies, approve/reject gated actions, and verify audit-chain integrity live.

## Architecture
```text
Citizen Goal
     │
     ▼
┌─────────────────────┐      Open Agentic Web Manifests
│   CivicRegistry     │ ◄── (domain, WCAG, READ/SUBMIT actions)
└─────────┬───────────┘
          │ Ranked Capabilities
          ▼
┌─────────────────────┐      PolicyConfig
│    PolicyGuard      │ ◄── (verified source, PII block, HITL gate)
└─────────┬───────────┘
          │ PolicyDecision (trust_score, allowed, requires_approval)
          ▼
┌─────────────────────┐
│ AgenticOrchestrator │ ──► Execute READ / Pause SUBMIT / SHA-256 Audit Chain
└─────────────────────┘
```

## Quickstart
```bash
# 1. Run the core engine CLI demo
python3 app.py

# 2. Run the unit test suite
python3 -m unittest discover -q

# 3. Open the interactive live web demo
open index.html
```

## Open-Source Sustainability
Support open-source public infrastructure via [Open Source Collective](https://opencollective.com/opensource).

---

## Ready-to-Paste Devpost Pitch Block

> **Inspiration**
> Millions of people struggle to navigate fragmented emergency-relief, healthcare, and public-benefits websites—especially during crises. As the web evolves into the **Open Agentic Web**, autonomous agents can bridge this civic access gap, *but only if they are transparent, accessible, privacy-preserving, and accountable to humans*.
>
> **What it does**
> **CivicMesh** is an open-source Agentic Web discovery, trust-verification, and human-in-the-loop orchestration engine. Citizens express a goal in plain language (e.g., *"Find wheelchair emergency shelter and reserve family intake"*), and CivicMesh discovers verified public-interest web capabilities, scores provenance and WCAG accessibility, blocks accidental PII leaks, pauses mutating `SUBMIT` actions for explicit user approval, and records every step in a SHA-256 tamper-evident audit chain.
>
> **How we built it**
> We engineered a zero-dependency Python 3 core (`app.py`) with a full `unittest` suite (`test_app.py`) alongside a self-contained dark-mode interactive web demo (`index.html`) using native Web Crypto SHA-256 hashing so anyone can inspect and verify agentic web governance right in the browser.
>
> **What's next for CivicMesh**
> Standardizing signed `/.well-known/agent-manifest.json` civic schemas, adding multilingual voice-first intake adapters, and partnering with open-source civic tech collectives to publish verified municipal service manifests.
