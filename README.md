<h1 align="center">🦉 ODockerFile</h1>

<p align="center"><b>Dockerfile &amp; Compose Security Linter</b><br/>
FROM · USER · ADD · ENV/ARG secrets · RUN · HEALTHCHECK · privileged · caps · host NS · mounts</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OScan"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/ODockerFile/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Lint Dockerfiles and compose files only for projects you own or are permitted to assess. ODockerFile is read-only and never builds or runs any image. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

ODockerFile lints **Dockerfiles** and **docker-compose** files **off disk**. A
stdlib Dockerfile parser and a minimal YAML (compose subset) parser build a
model, then a catalogue of rules checks base-image / `FROM` pinning, `USER` vs
root, `ADD` vs `COPY`, `ENV` / `ARG` secrets, `RUN` hygiene and `HEALTHCHECK`;
for compose it checks `privileged`, capabilities, host namespaces, mounts and
ports. Findings map to the **CIS Docker Benchmark v1.6** and **CWE**, carry a
score and an A–F grade, and come with hardened templates. It can scan a project
tree to discover all Docker files, and exports reports to TXT, Markdown, JSON,
CSV and SARIF.

## 💭 Why I built this

A single `FROM ubuntu:latest`, a stray `ADD`, or a secret baked into an `ENV`
turns a container into a liability — and compose files quietly grant
`privileged`, `cap_add: [ALL]` or a host-root bind mount. I wanted one offline
linter that reads both file types the way Docker does, knows the CIS benchmark
cold, maps each finding to CIS/CWE, grades it, hands back a hardened skeleton,
and emits SARIF for CI — without ever building or pulling an image.

## ✨ Features

- **Dockerfile rules** — `FROM` pinning, `USER`/root, `ADD` vs `COPY`, `ENV`/`ARG` secrets, `RUN` hygiene, `HEALTHCHECK`
- **Compose rules** — `privileged`, capabilities, host namespaces, mounts, ports
- **Discovery** — scan a project tree for all Dockerfiles & compose files
- **CIS Docker Benchmark v1.6 + CWE** mapping, score, A–F grade, hardened templates
- Export: **TXT · Markdown · JSON · CSV · SARIF**
- Interactive menu TUI and a full non-interactive CLI, `--demo` self-test

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/ODockerFile.git
cd ODockerFile
pip install .          # installs the `ODockerFile` command
# or: python3 -m odockerfile
```

## 🚀 Usage

```bash
ODockerFile                                   # interactive menu
ODockerFile --file Dockerfile                  # lint a Dockerfile
ODockerFile --file docker-compose.yml          # lint a compose file
ODockerFile --file Dockerfile --format sarif    # SARIF for CI
ODockerFile --demo --format json               # self-test on built-in fixtures
ODockerFile --list-rules                        # show the rule catalogue
```

## 🗂️ Project layout

A Python package (`odockerfile/`): `colour_design_system`, `banner`,
`ui_primitives`, `config`, `finding_model`, `rule_catalogue`,
`dockerfile_parser`, `finding_construction`, `dockerfile_rules`, `yaml_parser`,
`compose_rules`, `discovery`, `scoring`, `rendering`, `exports`,
`save_clipboard`, `hardened_templates`, `demo_selftest`, `interactive_modules`,
`main_menu`, `cli_non_interactive_mode` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/ODockerFile/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
