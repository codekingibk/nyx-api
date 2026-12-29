# Third-party notice: Decepticon skill library

`standard/`, `plugins/`, and `shared/` under this directory contain the SKILL.md playbook
library vendored unmodified from:

- Project: Decepticon — Autonomous Hacking Agent for Red Team
- Source: https://github.com/BitterSecurity/Decepticon
- Revision: `63a4883` (main, 2026-12-29)
- Path in source: `packages/decepticon/decepticon/skills/`
- License: Apache License 2.0 (see `LICENSE` in this directory)

NYX loads these markdown playbooks on demand through the `skill_search` and `load_skill`
tools and adapts tool names in the agent prompt (`bash` -> `kali_exec`, etc.). No playbook
content was modified.
