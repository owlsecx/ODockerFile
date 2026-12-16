from __future__ import annotations

from pathlib import Path
import json
import os
import shutil
import tempfile

from .colour_design_system import C, color
from .discovery import scan_targets
from .exports import _FORMATTERS
from .finding_model import sev_at_least
from .hardened_templates import _DOCKERIGNORE, hardened_compose, hardened_dockerfile
from .rule_catalogue import RULES
from .scoring import all_findings
from .ui_primitives import err, info, ok, print_header, section, table, warn

# ═══════════════════════════════════════════════════════════════
# SELF-TEST / DEMO
# ═══════════════════════════════════════════════════════════════


_DEMO_WEAK_DOCKERFILE = """FROM python:2.7-slim AS legacy
RUN pip install requests

FROM ubuntu:latest
MAINTAINER bad@example.com
USER root
ENV DB_PASSWORD=SuperS3cretPassw0rd AWS_ACCESS_KEY_ID=OWLSECDEMOAWSKEYID00
ARG GITHUB_TOKEN
ADD https://example.com/tool.tar.gz /opt/
RUN apt-get update && apt-get install -y curl openssh-server sudo netcat
RUN curl -fsSL https://get.example.com/install.sh | bash
RUN wget --no-check-certificate http://example.com/bin -O /usr/local/bin/x && chmod 777 /usr/local/bin/x
RUN chmod u+s /usr/bin/find
COPY id_rsa /root/.ssh/id_rsa
COPY app.sh /tmp/app.sh
EXPOSE 22 2375 3306
VOLUME /var/run/docker.sock
WORKDIR app
CMD /tmp/app.sh
"""

_DEMO_WEAK_COMPOSE = """version: "3.8"
services:
  web:
    image: nginx
    privileged: true
    network_mode: host
    pid: host
    cap_add:
      - SYS_ADMIN
      - NET_ADMIN
    security_opt:
      - seccomp:unconfined
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /:/host
      - /etc:/hostetc
    environment:
      - MYSQL_ROOT_PASSWORD=hunter2hunter2
      - DOCKER_HOST=tcp://10.0.0.5:2375
    restart: always
  db:
    image: postgres:latest
    user: root
    ports:
      - "5432:5432"
      - "2375:2375"
    devices:
      - /dev/mem:/dev/mem
"""

def _demo_hardened_python() -> str:
    return hardened_dockerfile("python", 8080).replace(
        "python:3.12.4-slim-bookworm",
        "python:3.12.4-slim-bookworm@sha256:" + "a" * 64)

def run_demo(verbose: bool = True) -> int:
    """Create weak + hardened fixtures in a temp dir, lint, verify, delete. Exit 0 ok / 3 missed."""
    expect_weak_df = ["DF001", "DF003", "DF011", "DF020", "DF021", "DF022", "DF030", "DF032", "DF033",
                      "DF034", "DF040", "DF041", "DF048", "DF050", "DF052", "DF053", "DF054", "DF055",
                      "DF060", "DF061", "DF062", "DF070", "DF072", "DF074", "DF013", "DF049"]
    expect_weak_dc = ["DC001", "DC002", "DC003", "DC006", "DC020", "DC021", "DC030", "DC031", "DC032",
                      "DC035", "DC040", "DC041", "DC043", "DC050", "DC052", "DC007", "DC056", "DC058"]
    tmp = tempfile.mkdtemp(prefix="odockerfile-demo-")
    rc = 0
    try:
        weak = Path(tmp) / "weak"
        hard = Path(tmp) / "hardened"
        weak.mkdir(); hard.mkdir()
        (weak / "Dockerfile").write_text(_DEMO_WEAK_DOCKERFILE, encoding="utf-8")
        (weak / "docker-compose.yml").write_text(_DEMO_WEAK_COMPOSE, encoding="utf-8")
        (hard / "Dockerfile").write_text(_demo_hardened_python(), encoding="utf-8")
        (hard / "docker-compose.yml").write_text(
            hardened_compose("app", "registry.example.com/app:1.0.0@sha256:" + "b" * 64), encoding="utf-8")
        (hard / ".dockerignore").write_text(_DOCKERIGNORE, encoding="utf-8")
        print_header("ODockerFile self-test")
        info("Fixtures in " + tmp)
        wrep = scan_targets([], [], [str(weak)])
        hrep = scan_targets([], [], [str(hard)])
        got = {f["rule"] for f in all_findings(wrep)}
        missed = [r for r in expect_weak_df + expect_weak_dc if r not in got]
        section("Weak fixtures")
        rows = []
        for rid in expect_weak_df + expect_weak_dc:
            rows.append([rid, RULES[rid]["severity"], RULES[rid]["title"][:44],
                         color("DETECTED", C.GREEN) if rid in got else color("MISSED", C.RED + C.BOLD)])
        table(["Rule", "Sev", "Title", "Result"], rows)
        print()
        info("Weak set: " + str(wrep["total"]) + " findings, grade " + wrep["grade"] +
             ", score " + str(wrep["score"]))
        hbad = [f for f in all_findings(hrep) if sev_at_least(f["severity"], "medium")]
        section("Hardened fixtures")
        info("Hardened set: " + str(hrep["total"]) + " findings, grade " + hrep["grade"] +
             ", score " + str(hrep["score"]))
        for f in hbad:
            warn("unexpected " + f["severity"] + " " + f["rule"] + " " + f["title"] + " (" +
                 os.path.basename(f["file"]) + ":" + str(f["line"]) + ")")
        # export round-trip sanity
        for fmt, fn in _FORMATTERS.items():
            txt = fn(wrep)
            if fmt in ("json", "sarif"):
                json.loads(txt)
            if not txt:
                missed.append("export:" + fmt)
        print()
        if missed:
            err("Missed detections: " + ", ".join(missed))
            rc = 3
        else:
            ok("All " + str(len(expect_weak_df) + len(expect_weak_dc)) + " expected weak detections confirmed.")
        if hbad:
            err(str(len(hbad)) + " medium+ finding(s) on hardened set (false positives).")
            rc = 3
        else:
            ok("Hardened set clean at medium+ (no false positives).")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        if not Path(tmp).exists():
            info("Temporary fixtures removed.")
    return rc
