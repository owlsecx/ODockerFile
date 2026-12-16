# ODockerFile — Dockerfile & Compose Security Linter
# Lints Dockerfiles and docker-compose files off disk (read-only): a
# stdlib Dockerfile parser and a minimal YAML (compose subset) parser
# build a model, then rules check base image / FROM pinning, USER /
# root, ADD vs COPY, ENV/ARG secrets, RUN hygiene, HEALTHCHECK, and
# for compose: privileged, capabilities, host namespaces and mounts.
# Findings map to the CIS Docker Benchmark v1.6 and CWE with a score,
# an A–F grade, hardened templates and TXT / MD / JSON / CSV / SARIF
# export. Standard library only.

__version__ = "1.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
