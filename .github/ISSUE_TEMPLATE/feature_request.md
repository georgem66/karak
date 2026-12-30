---
name: Feature request
about: Propose a new defensive sensor, playbook, CLI flag or integration
title: "feat: "
labels: ["enhancement"]
---

## Problem statement

Describe the security gap or operator pain point you want to solve.

## Proposed behavior

Explain the expected CLI interface, configuration or output contract.

## Security and offline constraints

- Does this work offline with zero new mandatory dependencies?
- How does it fail closed or degrade to `CheckState.UNKNOWN` when OS visibility is restricted?
- Does it keep all actions strictly defensive with no hack-back behavior?

## Alternatives considered

List any simpler workarounds or existing Karak modules you reviewed.
