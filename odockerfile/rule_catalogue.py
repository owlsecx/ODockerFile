from __future__ import annotations

from typing import Dict, List, Tuple
import re

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE  (CIS Docker Benchmark v1.6 / CWE mapping)
# ═══════════════════════════════════════════════════════════════


RULES: Dict[str, Dict[str, str]] = {}

def _rule(rid: str, severity: str, category: str, title: str, cis: str, cwe: str,
          desc: str, fix: str, kind: str = "") -> None:
    RULES[rid] = {
        "id": rid, "severity": severity, "category": category, "title": title,
        "cis": cis, "cwe": cwe, "description": desc, "fix": fix,
        "kind": kind or ("dockerfile" if rid.startswith("DF") else "compose"),
    }

# ── Dockerfile: base image ─────────────────────────────────────
_rule("DF001", "medium", "image", "Base image uses 'latest' or no tag", "4.7 / 4.2", "CWE-1357", "A mutable tag (implicit or explicit 'latest') makes builds non-reproducible and can silently pull a different, possibly vulnerable or malicious, image.", "Pin an explicit version tag, e.g. 'FROM python:3.11.9-slim-bookworm', ideally with @sha256 digest.")
_rule("DF002", "low", "image", "Base image not pinned by digest", "4.2", "CWE-494", "Tags can be re-pointed by the registry owner or an attacker who compromises it. Only a content digest guarantees the exact bytes used.", "Append the digest: 'FROM image:tag@sha256:<digest>' and update it via Renovate/Dependabot.")
_rule("DF003", "high", "image", "End-of-life / deprecated base image", "4.3", "CWE-1104", "The base image release is end-of-life and no longer receives security updates.", "Move to a supported release (e.g. debian:bookworm-slim, ubuntu:24.04, python:3.12-slim).")
_rule("DF004", "low", "image", "Base image from non-allow-listed registry", "4.2", "CWE-829", "The image is pulled from a registry outside the configured trusted list.", "Mirror the image into a trusted internal registry or add the registry to trusted_registries.")
_rule("DF005", "info", "image", "Base image tag is a moving major/minor alias", "4.7", "CWE-1357", "Short tags such as 'node:20' or 'alpine:3' move with every patch release.", "Use a full patch version and/or digest to get reproducible builds.")
_rule("DF006", "low", "image", "FROM --platform hard-coded", "", "CWE-1357", "Hard-coding --platform breaks multi-arch builds and may pull emulated images.", "Use the automatic $BUILDPLATFORM / $TARGETPLATFORM build args instead.")
_rule("DF007", "medium", "image", "Base image references an ARG with no default", "4.7", "CWE-1357", "FROM ${ARG} without a default lets any caller substitute an arbitrary base image.", "Give the ARG a pinned default value: 'ARG BASE=debian:bookworm-slim@sha256:...'.")

# ── Dockerfile: user ───────────────────────────────────────────
_rule("DF010", "high", "user", "No USER instruction — container runs as root", "4.1", "CWE-250", "Without a USER instruction the process runs as UID 0. A container escape or file-write bug then yields root on the host namespace.", "Create an unprivileged user and switch to it: 'RUN useradd -r -u 10001 app' then 'USER 10001'.")
_rule("DF011", "high", "user", "Final USER is root", "4.1", "CWE-250", "The last USER instruction of the final stage is root/0, so the runtime process is root.", "End the final stage with 'USER <non-root uid>' after all privileged RUN steps.")
_rule("DF012", "medium", "user", "sudo used inside RUN", "4.1", "CWE-250", "sudo in images is unnecessary (build already runs as root) and leaves an escalation path.", "Drop sudo; run privileged steps before the USER switch and remove the sudo package.")
_rule("DF013", "medium", "user", "sudo / su package installed or NOPASSWD sudoers", "4.1", "CWE-269", "Installing sudo or writing NOPASSWD rules gives the runtime user a trivial path to root.", "Do not install sudo; never write NOPASSWD sudoers entries in images.")
_rule("DF014", "low", "user", "USER uses a name instead of numeric UID", "4.1", "CWE-250", "Kubernetes 'runAsNonRoot' cannot verify a named user; numeric UIDs are verifiable.", "Use 'USER 10001:10001' (numeric uid:gid).")

# ── Dockerfile: secrets ────────────────────────────────────────
_rule("DF020", "critical", "secrets", "Secret value hard-coded in ENV", "4.10", "CWE-798", "ENV values are stored in the image config and every layer history — anyone who can pull the image can read them with 'docker inspect'.", "Inject secrets at runtime (orchestrator secrets) or use 'RUN --mount=type=secret' at build time.")
_rule("DF021", "high", "secrets", "Secret passed through ARG", "4.10", "CWE-798", "Build args are recorded in 'docker history' and in provenance attestations.", "Use BuildKit secrets: 'RUN --mount=type=secret,id=token cat /run/secrets/token'.")
_rule("DF022", "high", "secrets", "Sensitive file copied into image", "4.10", "CWE-538", "Private keys, .env files, cloud credentials or keystores were copied into a layer. Deleting them later does not remove them from earlier layers.", "Exclude them in .dockerignore and mount them at runtime or via --mount=type=secret.")
_rule("DF023", "critical", "secrets", "Credentials embedded in RUN command", "4.10", "CWE-798", "A token, password or credential-bearing URL appears in a RUN command and is stored in the layer history.", "Use 'RUN --mount=type=secret' or an SSH mount ('--mount=type=ssh') for private fetches.")
_rule("DF024", "high", "secrets", "Private key material embedded inline", "4.10", "CWE-321", "A PEM private key header was found inline in the Dockerfile.", "Remove the key, rotate it, and supply keys at runtime only.")
_rule("DF025", "low", "secrets", "COPY of entire build context", "4.10", "CWE-538", "'COPY . .' without a .dockerignore can leak .git, .env, keys and local configs.", "Add a strict .dockerignore (deny-by-default) or copy only the required paths.")

# ── Dockerfile: supply chain ───────────────────────────────────
_rule("DF030", "high", "supply", "ADD fetches a remote URL", "4.9", "CWE-494", "ADD <url> downloads without checksum verification and caches unpredictably.", "Use 'ADD --checksum=sha256:<hash> <url>' or RUN curl with sha256sum -c verification.")
_rule("DF031", "low", "supply", "ADD used where COPY suffices", "4.9", "CWE-829", "ADD auto-extracts archives and has surprising semantics; COPY is explicit.", "Replace ADD with COPY for local files and directories.")
_rule("DF032", "high", "supply", "Remote script piped into a shell (curl | sh)", "4.9", "CWE-494", "Piping a downloaded script straight into a shell executes unverified remote code at build time.", "Download to a file, verify a pinned sha256/signature, then execute.")
_rule("DF033", "high", "supply", "TLS certificate verification disabled", "4.9", "CWE-295", "curl -k / wget --no-check-certificate / --trusted-host / sslVerify=false allow MITM of downloads.", "Remove the insecure flag and install the proper CA bundle (ca-certificates).")
_rule("DF034", "medium", "supply", "Download over plain HTTP", "4.9", "CWE-319", "Artifacts fetched over http:// can be tampered with in transit.", "Use https:// and verify a checksum or signature.")
_rule("DF035", "medium", "supply", "Package signature/GPG checks disabled or weakened", "4.9", "CWE-347", "Flags such as --allow-unauthenticated, --nogpgcheck, apt-key add or [trusted=yes] disable repository authenticity guarantees.", "Keep signature checks on; use signed-by= keyrings under /etc/apt/keyrings.")
_rule("DF036", "low", "supply", "pip/npm/go install from VCS or URL without pinning", "4.9", "CWE-1357", "Installing from git+/http URLs without a commit hash or --require-hashes is not reproducible.", "Pin to an immutable commit/sha and use hash-checking mode where supported.")
_rule("DF037", "info", "supply", "npm install instead of npm ci", "", "CWE-1357", "'npm install' may resolve different versions than the lockfile.", "Use 'npm ci --omit=dev' with a committed package-lock.json.")
_rule("DF038", "medium", "supply", "TLS verification disabled via ENV", "4.9", "CWE-295", "Environment flags such as NODE_TLS_REJECT_UNAUTHORIZED=0 or PYTHONHTTPSVERIFY=0 disable TLS verification for every process in the container.", "Remove the variable; trust a private CA by adding it to the system bundle instead.")

# ── Dockerfile: package hygiene ────────────────────────────────
_rule("DF040", "low", "packages", "apt-get install without --no-install-recommends", "4.3", "CWE-1104", "Recommended packages bloat the image and widen the attack surface.", "Use 'apt-get install -y --no-install-recommends <pkgs>'.")
_rule("DF041", "low", "packages", "apt cache / lists not cleaned in same layer", "4.3", "CWE-459", "Leaving /var/lib/apt/lists in the layer increases size and leaks repository metadata.", "Finish the RUN with '&& rm -rf /var/lib/apt/lists/*' (or use a cache mount).")
_rule("DF042", "low", "packages", "apt-get upgrade / dist-upgrade in image", "4.7", "CWE-1357", "In-image upgrades make builds non-reproducible; rebuild on a newer base instead.", "Rebuild regularly from a freshly pinned, patched base image.")
_rule("DF043", "low", "packages", "Package install without -y (non-interactive)", "", "CWE-1357", "Interactive prompts can hang or abort automated builds.", "Pass -y / --yes / -q to the package manager.")
_rule("DF044", "low", "packages", "apk add without --no-cache", "4.3", "CWE-459", "The apk index cache remains in the layer.", "Use 'apk add --no-cache <pkgs>'.")
_rule("DF045", "low", "packages", "yum/dnf/zypper cache not cleaned", "4.3", "CWE-459", "Package metadata caches remain in the layer.", "Append '&& yum clean all' / 'dnf clean all' / 'zypper clean -a' in the same RUN.")
_rule("DF046", "low", "packages", "pip install without --no-cache-dir", "4.3", "CWE-459", "The pip wheel cache is baked into the layer.", "Use 'pip install --no-cache-dir' or set PIP_NO_CACHE_DIR=1.")
_rule("DF047", "info", "packages", "Unpinned package versions", "4.7", "CWE-1357", "Packages installed without explicit versions are not reproducible.", "Pin versions (pkg=1.2.3 / pkg==1.2.3) or rely on a pinned base and lockfiles.")
_rule("DF048", "medium", "packages", "SSH server installed in image", "4.8", "CWE-284", "Running sshd inside a container adds an unnecessary remote login surface.", "Use 'docker exec' / 'kubectl exec' for access; remove openssh-server.")
_rule("DF049", "low", "packages", "Debugging / network attack tools installed", "4.3", "CWE-1104", "Tools such as netcat, nmap, tcpdump, gcc or telnet in a runtime image aid attackers.", "Install build/debug tools only in a builder stage of a multi-stage build.")

# ── Dockerfile: filesystem ─────────────────────────────────────
_rule("DF050", "medium", "filesystem", "World-writable permissions (chmod 777 / o+w)", "4.8", "CWE-732", "World-writable files or directories let any process in the container tamper with them.", "Grant the minimum mode (e.g. 0755 dirs / 0644 files) and chown to the app user.")
_rule("DF051", "medium", "filesystem", "COPY/ADD --chmod sets world-writable mode", "4.8", "CWE-732", "The --chmod flag grants write permission to 'other'.", "Use --chmod=0755 / 0644 and --chown=<uid>:<gid>.")
_rule("DF052", "medium", "filesystem", "COPY/ADD target is a world-writable location", "4.8", "CWE-379", "Copying artefacts into /tmp, /var/tmp or /dev/shm places them in sticky world-writable directories where they can be replaced or symlink-raced.", "Copy into an application directory owned by the app user (e.g. /app, /opt/app).")
_rule("DF053", "medium", "filesystem", "setuid / setgid bit set", "4.8", "CWE-250", "Adding setuid/setgid binaries creates privilege-escalation paths.", "Remove 'chmod u+s/g+s'; optionally strip existing bits: find / -perm /6000 -exec chmod a-s {} +.")
_rule("DF054", "medium", "filesystem", "VOLUME on a sensitive path", "5.5", "CWE-668", "Declaring VOLUME on /, /etc, /root, /var/run or similar invites mounting host-sensitive data.", "Declare volumes only for application data directories.")
_rule("DF055", "low", "filesystem", "WORKDIR uses a relative path", "", "CWE-1357", "Relative WORKDIR depends on previous state and is error-prone.", "Use an absolute path: 'WORKDIR /app'.")
_rule("DF056", "info", "filesystem", "'cd' used inside RUN instead of WORKDIR", "", "CWE-1357", "Changing directories inside RUN is fragile and does not persist.", "Use WORKDIR to change the working directory.")

# ── Dockerfile: network ────────────────────────────────────────
_rule("DF060", "medium", "network", "EXPOSE of SSH/Telnet/RDP port", "5.8", "CWE-284", "Remote shell ports should never be part of a container image.", "Remove the EXPOSE line and the remote-login service.")
_rule("DF061", "high", "network", "EXPOSE of Docker daemon API port", "2.1 / 5.8", "CWE-306", "Ports 2375/2376 are the Docker Engine API; exposing them is equivalent to host root.", "Never expose the Docker API from an image.")
_rule("DF062", "low", "network", "EXPOSE of database / admin port", "5.8", "CWE-668", "Database and admin ports should stay on internal networks only.", "Expose only the application port; keep data stores on internal networks.")
_rule("DF063", "info", "network", "EXPOSE of privileged port (<1024)", "5.7", "CWE-250", "Binding to ports below 1024 requires root or CAP_NET_BIND_SERVICE.", "Listen on an unprivileged port (e.g. 8080) and map it externally.")
_rule("DF064", "low", "network", "Invalid EXPOSE specification", "", "CWE-20", "The EXPOSE value is not a valid port, range or port/protocol.", "Use 'EXPOSE 8080' or 'EXPOSE 8080/tcp'.")

# ── Dockerfile: health / lifecycle / style ─────────────────────
_rule("DF070", "low", "health", "No HEALTHCHECK instruction", "4.6", "CWE-693", "Without a HEALTHCHECK the engine cannot detect a hung or compromised service.", "Add e.g. 'HEALTHCHECK --interval=30s --timeout=3s CMD curl -fsS http://localhost:8080/health || exit 1'.")
_rule("DF071", "low", "health", "HEALTHCHECK explicitly disabled", "4.6", "CWE-693", "HEALTHCHECK NONE disables any health check inherited from the base image.", "Provide a real HEALTHCHECK command.")
_rule("DF072", "low", "style", "ENTRYPOINT/CMD in shell form", "", "CWE-755", "Shell form wraps the process in /bin/sh -c so it does not receive SIGTERM (PID 1 problem).", "Use JSON exec form: CMD [\"/app/server\", \"--port\", \"8080\"].")
_rule("DF073", "low", "style", "Multiple CMD/ENTRYPOINT/HEALTHCHECK in one stage", "", "CWE-1164", "Only the last one takes effect; earlier ones are dead code and confusing.", "Keep a single CMD / ENTRYPOINT / HEALTHCHECK per stage.")
_rule("DF074", "info", "style", "Deprecated MAINTAINER instruction", "", "CWE-477", "MAINTAINER is deprecated.", "Use 'LABEL org.opencontainers.image.authors=\"...\"'.")
_rule("DF075", "low", "style", "Pipe in RUN without 'set -o pipefail'", "", "CWE-754", "Failures on the left of a pipe are ignored, so a failed download may still succeed the build.", "Use 'SHELL [\"/bin/bash\", \"-o\", \"pipefail\", \"-c\"]' or prefix 'set -o pipefail &&'.")
_rule("DF076", "info", "style", "ONBUILD trigger present", "", "CWE-829", "ONBUILD instructions execute in downstream builds and can surprise consumers.", "Prefer explicit build steps in downstream Dockerfiles.")
_rule("DF077", "low", "style", "COPY --from references unknown stage", "", "CWE-1357", "COPY --from names a stage alias that is not defined; Docker will try to pull it as an image.", "Define the stage with 'FROM ... AS <name>' or reference a pinned image.")
_rule("DF078", "low", "style", "Duplicate stage alias", "", "CWE-1164", "Two stages share the same alias; COPY --from becomes ambiguous.", "Give every stage a unique alias.")
_rule("DF079", "info", "style", "Unknown or malformed instruction", "", "CWE-20", "The line does not begin with a valid Dockerfile instruction.", "Fix the typo or line continuation.")
_rule("DF080", "medium", "runtime", "Interactive login shell or init system used as CMD", "4.1", "CWE-250", "Running systemd/init or a login shell as PID 1 usually implies a fat, privileged container.", "Run a single application process; use tini/--init for reaping.")

# ── Compose: privileges ────────────────────────────────────────
_rule("DC001", "critical", "runtime", "Service runs privileged", "5.4", "CWE-250", "privileged: true disables almost all isolation — device access, all capabilities, no seccomp/AppArmor. It is equivalent to root on the host.", "Remove 'privileged: true'; grant only the specific capability or device required.")
_rule("DC002", "critical", "runtime", "Dangerous capability added (SYS_ADMIN / ALL)", "5.3", "CWE-250", "CAP_SYS_ADMIN (or ALL) allows mount, namespace and many kernel operations enabling escape.", "Drop the capability; use cap_drop: [ALL] and add back only narrow ones like NET_BIND_SERVICE.")
_rule("DC003", "high", "runtime", "High-risk capability added", "5.3", "CWE-250", "Capabilities such as SYS_PTRACE, SYS_MODULE, NET_ADMIN, DAC_READ_SEARCH, SYS_RAWIO or BPF significantly weaken isolation.", "Remove the capability or isolate the workload on a dedicated host.")
_rule("DC004", "low", "runtime", "Capabilities not dropped (no cap_drop: [ALL])", "5.3", "CWE-250", "The default capability set includes CHOWN, DAC_OVERRIDE, SETUID, NET_RAW and more.", "Add 'cap_drop: [ALL]' and only cap_add what is strictly needed.")
_rule("DC005", "low", "runtime", "no-new-privileges not set", "5.25", "CWE-269", "Without no-new-privileges, setuid binaries can elevate privileges inside the container.", "Add 'security_opt: [\"no-new-privileges:true\"]'.")
_rule("DC006", "high", "runtime", "Seccomp / AppArmor / SELinux confinement disabled", "5.2 / 5.21", "CWE-693", "security_opt disables a mandatory access control or syscall filter profile.", "Remove 'seccomp:unconfined' / 'apparmor:unconfined' / 'label:disable'.")
_rule("DC007", "medium", "user", "Service explicitly runs as root", "4.1", "CWE-250", "'user: root' / '0' overrides any non-root USER from the image.", "Set 'user: \"10001:10001\"' or rely on the image's non-root USER.")
_rule("DC008", "low", "runtime", "Root filesystem is writable (read_only not set)", "5.12", "CWE-732", "A writable rootfs lets an attacker persist tools or modify binaries.", "Set 'read_only: true' and use tmpfs for scratch paths.")
_rule("DC009", "high", "runtime", "Systempaths unmasked", "5.21", "CWE-693", "systempaths=unconfined exposes /proc and /sys paths normally masked by the runtime.", "Remove 'systempaths=unconfined'.")
_rule("DC010", "medium", "runtime", "OOM killer disabled", "5.10", "CWE-400", "oom_kill_disable lets a runaway container exhaust host memory.", "Remove oom_kill_disable and set a memory limit.")

# ── Compose: namespaces ────────────────────────────────────────
_rule("DC020", "high", "isolation", "Host network namespace shared", "5.9", "CWE-668", "network_mode: host gives the container the host's interfaces, bypassing network isolation.", "Use a user-defined bridge network and publish only required ports.")
_rule("DC021", "high", "isolation", "Host PID namespace shared", "5.15", "CWE-668", "pid: host lets the container see and signal every host process.", "Remove 'pid: host'.")
_rule("DC022", "medium", "isolation", "Host IPC namespace shared", "5.16", "CWE-668", "ipc: host exposes host shared memory segments.", "Remove 'ipc: host' (use 'ipc: private' or 'shareable' between services).")
_rule("DC023", "medium", "isolation", "Host UTS namespace shared", "5.20", "CWE-668", "uts: host allows the container to change the host's hostname.", "Remove 'uts: host'.")
_rule("DC024", "medium", "isolation", "User namespace remapping disabled", "5.30", "CWE-250", "userns_mode: host disables user-namespace remapping for this service.", "Remove 'userns_mode: host'.")
_rule("DC025", "medium", "isolation", "Host cgroup namespace / custom cgroup parent", "5.24", "CWE-668", "cgroup: host or cgroup_parent places the container outside its default cgroup hierarchy.", "Remove 'cgroup: host' / 'cgroup_parent'.")
_rule("DC026", "medium", "isolation", "Namespaced kernel sysctl modified", "5.3", "CWE-15", "Changing kernel.* / net.* sysctls from a container may weaken host networking or security.", "Avoid sysctls unless strictly required and reviewed.")

# ── Compose: mounts ────────────────────────────────────────────
_rule("DC030", "critical", "mounts", "Docker socket mounted into container", "5.31", "CWE-250", "Mounting /var/run/docker.sock gives full control of the Docker daemon — trivially host root.", "Remove the mount; use a socket proxy with an allow-list (e.g. tecnativa/docker-socket-proxy) if unavoidable.")
_rule("DC031", "critical", "mounts", "Host root filesystem bind-mounted", "5.5", "CWE-668", "Mounting '/' exposes the entire host filesystem to the container.", "Mount only the specific directory the service needs, read-only.")
_rule("DC032", "high", "mounts", "Sensitive host directory bind-mounted", "5.5", "CWE-668", "Host paths such as /etc, /proc, /sys, /boot, /dev, /root, /var/lib/docker or /home are mounted.", "Remove the mount or narrow it to a single file mounted ':ro'.")
_rule("DC033", "low", "mounts", "Bind mount without read-only flag", "5.5", "CWE-732", "Host bind mounts are writable by default.", "Append ':ro' (short syntax) or 'read_only: true' (long syntax) when write access is not needed.")
_rule("DC034", "medium", "mounts", "Bind propagation set to shared", "5.19", "CWE-668", "Shared mount propagation lets mounts made in the container appear on the host.", "Use the default 'rprivate' propagation.")
_rule("DC035", "high", "mounts", "Host device mapped into container", "5.17", "CWE-250", "Raw device access (/dev/mem, /dev/kmem, block devices) can bypass isolation.", "Remove the device mapping or restrict it with :r permissions.")

# ── Compose: network ───────────────────────────────────────────
_rule("DC040", "critical", "network", "Docker API port published", "2.1", "CWE-306", "Publishing 2375/2376 exposes the Docker Engine API — remote root.", "Never publish the Docker API.")
_rule("DC041", "medium", "network", "Sensitive port published on all interfaces", "5.13", "CWE-668", "A database/admin/remote-shell port is published without a bind address (0.0.0.0).", "Bind to localhost ('127.0.0.1:5432:5432') or keep it on an internal network only.")
_rule("DC042", "low", "network", "Port published on all interfaces", "5.13", "CWE-668", "Published ports without an explicit host IP listen on every host interface.", "Prefix the host IP: '127.0.0.1:8080:8080' or the specific ingress address.")
_rule("DC043", "high", "network", "Unencrypted remote Docker host in environment", "2.6", "CWE-319", "DOCKER_HOST=tcp://...:2375 means unauthenticated, plaintext Engine API access.", "Use TLS (2376 with DOCKER_TLS_VERIFY=1) or SSH-based contexts.")

# ── Compose: secrets / image / resources / lifecycle ───────────
_rule("DC050", "high", "secrets", "Secret value hard-coded in environment", "4.10", "CWE-798", "Plaintext credentials in compose environment end up in VCS and 'docker inspect'.", "Use compose 'secrets:' or an env_file excluded from VCS, sourced from a vault.")
_rule("DC051", "high", "secrets", "Secret passed as build arg", "4.10", "CWE-798", "build.args values are recorded in image history.", "Use 'build.secrets' with BuildKit secret mounts.")
_rule("DC052", "medium", "image", "Service image uses 'latest' or no tag", "4.7 / 5.27", "CWE-1357", "Mutable tags pull unpredictable images at deploy time.", "Pin version and digest: 'image: nginx:1.27.0@sha256:...'.")
_rule("DC053", "low", "resources", "No memory limit", "5.10", "CWE-400", "Without a memory limit one container can starve the host (DoS).", "Set 'mem_limit' or 'deploy.resources.limits.memory'.")
_rule("DC054", "low", "resources", "No PIDs limit", "5.28", "CWE-400", "A fork bomb inside the container can exhaust host PIDs.", "Set 'pids_limit: 200' (or deploy.resources.limits.pids).")
_rule("DC055", "info", "resources", "No CPU limit", "5.11", "CWE-400", "Without CPU shares/limits a container can monopolise host CPU.", "Set 'cpus' or 'deploy.resources.limits.cpus'.")
_rule("DC056", "info", "health", "Restart policy 'always' / 'unless-stopped'", "5.14", "CWE-400", "Unbounded restarts can hide crash loops; CIS recommends on-failure with a max retry count.", "Use 'restart: on-failure:5' or deploy.restart_policy.max_attempts.")
_rule("DC057", "low", "health", "Healthcheck disabled for service", "5.26", "CWE-693", "healthcheck.disable: true turns off health monitoring.", "Define a healthcheck test for the service.")
_rule("DC058", "info", "style", "Compose 'version' key is obsolete", "", "CWE-477", "The top-level 'version' key is ignored by Compose v2.", "Remove the 'version:' line.")
_rule("DC060", "low", "isolation", "Service on default network only", "5.29", "CWE-668", "All services share the default bridge; no network segmentation between tiers.", "Define separate frontend/backend networks and mark backend 'internal: true'.")
_rule("DC061", "info", "style", "Compose file could not be fully parsed", "", "CWE-20", "The YAML parser encountered unsupported or malformed syntax; some checks may be skipped.", "Validate the file with 'docker compose config'.")
_rule("DC062", "medium", "image", "Service builds from Dockerfile with findings", "4.x", "CWE-1357", "The service's build context Dockerfile was linted and produced high/critical issues.", "Fix the referenced Dockerfile findings.")

_SUGGESTION_SECRET_KEYS = re.compile(
    r"(pass(word|wd)?|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|"
    r"client[_-]?secret|auth|credential|cred|jwt|session[_-]?key|encryption[_-]?key|"
    r"aws_secret|db_pass|database_url|conn(ection)?_?str(ing)?|dsn|webhook|signing)",
    re.I)

_NOT_SECRET_KEYS = re.compile(
    r"(_file$|_path$|_dir$|_url_?file|_user(name)?$|_length$|_len$|_algo|_ttl|_timeout|"
    r"_expir|_policy|_header$|_name$|_mode$|^auth_?type$|_enabled$|_prefix$)", re.I)

_SECRET_VALUE_PATTERNS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("AWS access key id",      re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token",           re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("GitLab token",           re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b")),
    ("Slack token",            re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("Stripe secret key",      re.compile(r"\bsk_(live|test)_[A-Za-z0-9]{16,}\b")),
    ("Google API key",         re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("LLM API-style key",       re.compile(r"\bsk-[A-Za-z0-9]{32,}\b")),
    ("JWT",                    re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("Private key block",      re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY")),
    ("URL with credentials",   re.compile(r"\b[a-z][a-z0-9+.\-]*://[^/\s:@'\"]+:[^/\s@'\"$]{3,}@[^\s'\"]+", re.I)),
    ("npm token",              re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
]

_PLACEHOLDER_RE = re.compile(
    r"^(\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|<.*>|changeme|change_me|example|placeholder|xxx+|\*+|"
    r"none|null|false|true|0|1|yes|no|dummy|your[_-].*|todo|tbd|/run/secrets/.*|)$", re.I)

def looks_like_secret_value(val: str) -> bool:
    v = (val or "").strip().strip("'\"")
    if _PLACEHOLDER_RE.match(v):
        return False
    if "${" in v or v.startswith("$"):
        return False
    if v.startswith("/") and " " not in v and len(v) < 120:
        return False
    return len(v) >= 4

def secret_pattern_hits(text: str) -> List[str]:
    hits = []
    for name, rx in _SECRET_VALUE_PATTERNS:
        m = rx.search(text or "")
        if m:
            if name == "URL with credentials" and "$" in m.group(0):
                continue
            hits.append(name)
    return hits

def is_secret_key(name: str) -> bool:
    if not name:
        return False
    if _NOT_SECRET_KEYS.search(name):
        return False
    return bool(_SUGGESTION_SECRET_KEYS.search(name))

def mask(v: str, keep: int = 3) -> str:
    v = str(v)
    if len(v) <= keep * 2:
        return "*" * len(v)
    return v[:keep] + "*" * min(12, len(v) - keep * 2) + v[-keep:]
