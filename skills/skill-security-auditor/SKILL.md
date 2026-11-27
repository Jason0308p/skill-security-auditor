---
name: skill-security-auditor
description: Statically audit skills and packages before installation.
version: 0.1.0
author: Jeremy, Hermes Agent
license: MIT
platforms: [linux, macos, windows]
metadata:
  hermes:
    tags: [security, static-analysis, skills, mcp, npm]
    related_skills: []
---

# Skill Security Auditor

Audit local skills, public GitHub repositories, and npm packages without executing target content. Treat findings as review signals rather than proof that a package is safe or malicious.

## When to Use

- Before installing an unfamiliar skill, MCP server, or npm package.
- When reviewing a local skill directory for dangerous behavior.
- Don't use it as a replacement for sandboxing or manual source review.

## Prerequisites

- Python 3.10 or newer.
- The project installed, or `PYTHONPATH=src` set from the project root.
- Network access only when scanning GitHub or npm inputs.

## How to Run

Use `terminal(command="PYTHONPATH=src python -m skill_security_auditor.cli ./path --format text")` for a local directory.

## Quick Reference

- Local: `PYTHONPATH=src python -m skill_security_auditor.cli ./skill`
- GitHub: `PYTHONPATH=src python -m skill_security_auditor.cli --github owner/repo --ref main`
- npm: `PYTHONPATH=src python -m skill_security_auditor.cli --npm package --version 1.2.3`
- Formats: append `--format text`, `--format json`, or `--format markdown`.

## Procedure

1. Record an immutable source identity before review: a full 40-character Git commit SHA or an exact npm version plus registry digest. Branches and tags may be acquired for investigation but are not approvable provenance.
2. Download into a new credential-free review directory outside projects containing tokens, browser sessions, SSH keys, cloud configuration, or write-capable integrations.
3. Verify the downloaded artifact's provenance and digest against the provider or registry metadata before relying on the report.
4. Run the auditor through `terminal`; confirm it completes without executing any target files.
5. Review critical findings first, especially combined secret and network access, then inspect every cited source location manually.
6. Treat a clean report as limited heuristic evidence, not a safety guarantee. It does not approve installation or execution.
7. Obtain explicit user approval before isolated dynamic testing. Test only in a disposable sandbox with no credentials or production access, and approve each network or process action separately.

## Pitfalls

- Static rules can produce false positives and false negatives.
- High or critical findings produce exit code 1, which may look like a command failure in automation.
- Private repositories and authenticated npm registries are not supported by the MVP.

## Verification

Run `terminal(command="PYTHONPATH=src python -m unittest discover -s tests -v")`; completion requires every test to pass on the current platform.
