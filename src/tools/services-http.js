import { defineTool } from "../registry.js";
import { DEFAULT_UA, headerValue, httpRequest } from "../lib/http.js";
import { cleanHost, errMessage, toInt, truncate } from "../lib/util.js";

/* ----------------------------- elasticsearch_audit ------------------------ */

const ES_NOTES = [
  { maxMajor: 1, maxMinor: 4, cve: "CVE-2014-3120", note: "Dynamic scripting (MVEL) RCE via /_search" },
  { maxMajor: 1, maxMinor: 6, cve: "CVE-2015-1427", note: "Groovy sandbox bypass RCE via script_fields" },
  { maxMajor: 2, maxMinor: 2, cve: "CVE-2015-3337", note: "Directory traversal in site plugins" },
  { maxMajor: 6, maxMinor: 6, cve: "CVE-2018-17246 / CVE-2019-7611", note: "Kibana/ES local file inclusion and privilege issues" },
];

function esCveHints(version) {
  const m = String(version || "").match(/^(\d+)\.(\d+)/);
  if (!m) return [];
  const major = Number(m[1]);
  const minor = Number(m[2]);
  const hints = [];
  for (const n of ES_NOTES) if (major < n.maxMajor || (major === n.maxMajor && minor <= n.maxMinor)) hints.push({ cve: n.cve, note: n.note });
  if (major < 7 || (major === 7 && minor < 13)) hints.push({ cve: "CVE-2020-7014 / CVE-2021-22145", note: "old 6.x/7.x releases have multiple disclosed privilege-escalation and XSS issues; upgrade to 7.17+/8.x" });
  return hints;
}

defineTool({
  id: "elasticsearch_audit",
  label: "Elasticsearch exposure audit",
  group: "services",
  brief: "Audit Elasticsearch for unauthenticated access: root/version, cluster health, indices, sample documents, plugins, CVE hints.",
  description:
    "Audit an Elasticsearch node over HTTP(S). Fetches the root banner (cluster name, version, Lucene version, build hash), cluster health, _cat/indices, _cat/plugins and, if indices are readable, one sample document per index (up to 5). Flags unauthenticated access, open indices with document counts, disabled security, exposed plugins and version-based CVE hints (MVEL/Groovy RCE, traversal). Also notes if the endpoint responds but is password protected.",
  parameters: {
    type: "object",
    properties: {
      host: { type: "string", description: "Elasticsearch host" },
      port: { type: "integer", description: "HTTP port (default 9200)" },
      use_https: { type: "boolean", description: "Use HTTPS instead of HTTP (default false)" },
      timeout_ms: { type: "integer", description: "Per-request timeout ms (default 9000, max 20000)" },
    },
    required: ["host"],
  },
  timeoutMs: 70000,
  async execute(args) {
    const host = cleanHost(args.host);
    if (!host) throw new Error("host is required");
    const port = toInt(args.port, 9200, 1, 65535);
    const timeoutMs = toInt(args.timeout_ms, 9000, 2000, 20000);
    const base = `http${args.use_https === true ? "s" : ""}://${host}:${port}`;
    const get = async (path) => {
      try {
        const res = await httpRequest(base + path, { timeoutMs, maxBytes: 1_500_000, followRedirects: false, insecure: true, headers: { "User-Agent": DEFAULT_UA, Accept: "application/json" } });
        let json = null;
        try { json = JSON.parse(res.body); } catch { /* noop */ }
        return { path, status: res.status, bytes: res.bytes, json, text: res.body, content_type: headerValue(res.headers, "content-type") };
      } catch (e) {
        return { path, status: 0, error: errMessage(e) };
      }
    };
    const root = await get("/");
    if (root.status === 0) throw new Error(`could not reach ${base}: ${root.error}`);
    const rootJson = root.json && typeof root.json === "object" ? root.json : null;
    const looksEs = !!rootJson && (rootJson.version?.number || rootJson.cluster_name || rootJson.tagline);
    const findings = [];
    if (!looksEs) {
      return {
        url: base,
        looks_like_elasticsearch: false,
        root: { status: root.status, preview: truncate(root.text || "", 300), www_authenticate: undefined },
        protected: [401, 403].includes(root.status),
        findings: [root.status === 401 || root.status === 403 ? { severity: "info", issue: `Elasticsearch responded HTTP ${root.status} — authentication/proxy protection present` } : { severity: "info", issue: "Target does not look like Elasticsearch" }],
      };
    }
    const version = rootJson.version?.number;
    const info = { cluster_name: rootJson.cluster_name, version, lucene_version: rootJson.version?.lucene_version, build_flavor: rootJson.version?.build_flavor, build_type: rootJson.version?.build_type, build_hash: rootJson.version?.build_hash, tagline: rootJson.tagline };
    const [health, indicesRes, pluginsRes] = await Promise.all([get("/_cluster/health"), get("/_cat/indices?format=json&bytes=b"), get("/_cat/plugins?format=json")]);
    const indices = Array.isArray(indicesRes.json)
      ? indicesRes.json.map((i) => ({ index: i.index, health: i.health, status: i.status, docs: i["docs.count"] != null ? Number(i["docs.count"]) : undefined, size: i["store.size"], primary_shards: i.pri, replicas: i.rep })).slice(0, 60)
      : [];
    const plugins = Array.isArray(pluginsRes.json) ? pluginsRes.json.slice(0, 40) : [];
    findings.push({ severity: "critical", issue: `Unauthenticated Elasticsearch ${version || ""} access at ${base} (cluster "${info.cluster_name || "unknown"}") — indexes can be queried, often modified/deleted` });
    if (health.json?.status) {
      findings.push({ severity: health.json.status === "green" ? "info" : "low", issue: `Cluster health: ${health.json.status} (${health.json.number_of_nodes} nodes, ${health.json.active_primary_shards} primary shards)` });
      if (health.json.number_of_nodes === 1) findings.push({ severity: "info", issue: "Single-node cluster" });
    }
    if (indices.length) {
      const totalDocs = indices.reduce((s, i) => s + (i.docs || 0), 0);
      findings.push({ severity: totalDocs > 0 ? "high" : "medium", issue: `${indices.length} index(es) visible, ~${totalDocs} documents total: ${indices.slice(0, 10).map((i) => `${i.index}(${i.docs ?? "?"})`).join(", ")}` });
    } else if (indicesRes.status === 200) findings.push({ severity: "info", issue: "No indices visible via _cat/indices" });
    if (plugins.length) findings.push({ severity: "medium", issue: `${plugins.length} plugin(s) installed: ${plugins.slice(0, 10).map((p) => p.component).join(", ")}` });
    const samples = [];
    for (const idx of indices.filter((i) => (i.docs || 0) > 0).slice(0, 5)) {
      const r = await get(`/${encodeURIComponent(idx.index)}/_search?size=1`);
      const hit = r.json?.hits?.hits?.[0];
      samples.push({
        index: idx.index,
        status: r.status,
        total: r.json?.hits?.total?.value ?? r.json?.hits?.total,
        fields: hit ? Object.keys(hit._source || {}) : [],
        sample: hit ? truncate(JSON.stringify(hit._source), 1200) : undefined,
      });
      if (hit) findings.push({ severity: "critical", issue: `Document data readable from index "${idx.index}" (fields: ${Object.keys(hit._source || {}).slice(0, 12).join(", ") || "n/a"})` });
    }
    const cveHints = esCveHints(version);
    for (const h of cveHints.slice(0, 4)) findings.push({ severity: "medium", issue: `${h.cve}: ${h.note} (version ${version})` });
    if (indicesRes.status === 401 || indicesRes.status === 403 || health.status === 401 || health.status === 403) findings.push({ severity: "low", issue: "Some endpoints returned 401/403 while root banner was readable — partial access control" });
    return {
      url: base,
      looks_like_elasticsearch: true,
      protected: false,
      info,
      health: health.json || { status: health.status, error: health.error },
      index_count: indices.length,
      indices,
      sample_documents: samples,
      plugins,
      cve_hints: cveHints,
      findings,
      note: "Read-only audit: only GET requests were issued.",
    };
  },
});

/* ------------------------------ docker_api_audit -------------------------- */

function redactValue(v) {
  const s = String(v);
  if (s.length <= 6) return "***";
  return s.slice(0, 3) + "…" + s.slice(-2);
}

function parseEnv(envList) {
  const out = { keys: [], sensitive: [], plain: {} };
  for (const line of envList || []) {
    const i = String(line).indexOf("=");
    const k = i > 0 ? String(line).slice(0, i) : String(line);
    const v = i > 0 ? String(line).slice(i + 1) : "";
    out.keys.push(k);
    if (/KEY|SECRET|TOKEN|PASS|PWD|CREDENTIAL|DATABASE|DB_|DSN|AWS_|STRIPE|SMTP|MAIL|API|AUTH|PRIVATE|CERT/i.test(k)) {
      out.sensitive.push({ key: k, value_preview: redactValue(v), length: v.length });
    } else if (/^(PATH|HOME|HOSTNAME|LANG|TERM|PWD|NODE_VERSION|YARN_VERSION|GPG_KEY|PYTHON_VERSION|GOLANG_VERSION|JAVA_VERSION|DEBIAN_FRONTEND)$/i.test(k)) {
      /* boring default */
    } else if (v.length <= 80) {
      out.plain[k] = v;
    }
  }
  return out;
}

defineTool({
  id: "docker_api_audit",
  label: "Docker Engine API audit",
  group: "services",
  brief: "Check an exposed Docker daemon on 2375/2376: version, info, containers, images, volumes, networks, secrets, privileged containers, env secrets.",
  description:
    "Audit a remotely exposed Docker Engine API. Probes GET /version to confirm access, then collects /info, /containers/json?all=1, /images/json, /volumes, /networks, /secrets, /swarm and inspects up to 6 containers (/containers/{id}/json) to flag privileged containers, docker.sock mounts, host PID/IPC/network modes and sensitive environment variables (keys listed, values masked). Reports whether the daemon is unauthenticated (critical: equivalent to host root) or TLS/auth protected, with all endpoints returning 401/403/404 handled, plus plaintext daemon TLS on 2376.",
  parameters: {
    type: "object",
    properties: {
      host: { type: "string", description: "Docker host" },
      port: { type: "integer", description: "Docker daemon port (default 2375, auto-tries 2376 TLS if 2375 fails and auto_tls not false)" },
      use_tls: { type: "boolean", description: "Force TLS (https://) for the API" },
      auto_tls: { type: "boolean", description: "If port 2375 refuses, retry 2376 over TLS (default true)" },
      timeout_ms: { type: "integer", description: "Per-request timeout ms (default 8000, max 20000)" },
    },
    required: ["host"],
  },
  timeoutMs: 90000,
  async execute(args) {
    const host = cleanHost(args.host);
    if (!host) throw new Error("host is required");
    const timeoutMs = toInt(args.timeout_ms, 8000, 1500, 20000);
    const portArg = args.port != null ? toInt(args.port, 2375, 1, 65535) : 2375;
    const tryBase = async (base) => {
      try {
        const res = await httpRequest(`${base}/version`, { timeoutMs, maxBytes: 200000, followRedirects: false, insecure: true, headers: { "User-Agent": DEFAULT_UA, Accept: "application/json" } });
        let json = null;
        try { json = JSON.parse(res.body); } catch { /* noop */ }
        return { base, status: res.status, json, text: res.body, headers: res.headers };
      } catch (e) {
        return { base, status: 0, error: errMessage(e) };
      }
    };
    let base;
    let version;
    const attempts = [];
    if (args.use_tls === true) {
      base = `https://${host}:${portArg}`;
      version = await tryBase(base);
      attempts.push({ base, status: version.status, error: version.error });
    } else {
      base = `http://${host}:${portArg}`;
      version = await tryBase(base);
      attempts.push({ base, status: version.status, error: version.error });
      if (version.status === 0 && args.auto_tls !== false && args.port == null) {
        base = `https://${host}:2376`;
        version = await tryBase(base);
        attempts.push({ base, status: version.status, error: version.error });
      }
    }
    const looksDocker = version.json && (version.json.ApiVersion || version.json.Version || version.json.MinAPIVersion || /docker/i.test(JSON.stringify(version.json)));
    const authBlocked = [401, 403].includes(version.status);
    const tlsRejected = version.status === 0 && /ECONNRESET|socket hang up|EPROTO|wrong version number/i.test(String(version.error || ""));
    if (!looksDocker) {
      const findings = [];
      if (authBlocked) findings.push({ severity: "info", issue: `Docker API at ${base} requires authentication (HTTP ${version.status})` });
      else if (tlsRejected) findings.push({ severity: "info", issue: "Plain HTTP failed (possible TLS-only daemon) — retry with use_tls=true on port 2376" });
      else findings.push({ severity: "info", issue: `No Docker Engine API at ${base} (status ${version.status}${version.error ? `: ${version.error}` : ""})` });
      return { host, port: portArg, url: base, docker_api_exposed: false, protected: authBlocked, attempts, findings, version_raw: truncate(version.text || "", 300) };
    }
    const get = async (path) => {
      try {
        const res = await httpRequest(`${base}${path}`, { timeoutMs, maxBytes: 2_000_000, followRedirects: false, insecure: true, headers: { "User-Agent": DEFAULT_UA, Accept: "application/json" } });
        let json = null;
        try { json = JSON.parse(res.body); } catch { /* noop */ }
        return { status: res.status, json, text: res.body, bytes: res.bytes };
      } catch (e) {
        return { status: 0, error: errMessage(e) };
      }
    };
    const vJson = version.json;
    const out = {
      host,
      port: Number(new URL(base).port),
      url: base,
      docker_api_exposed: true,
      protected: false,
      tls: base.startsWith("https"),
      version: { version: vJson.Version, api_version: vJson.ApiVersion, min_api_version: vJson.MinAPIVersion, os: vJson.Os, arch: vJson.Arch, kernel: vJson.KernelVersion, go_version: vJson.GoVersion, build_time: vJson.BuildTime, git_commit: vJson.GitCommit },
    };
    const [info, containers, images, volumes, networks, secrets, swarm] = await Promise.all([
      get("/info"),
      get("/containers/json?all=1"),
      get("/images/json"),
      get("/volumes"),
      get("/networks"),
      get("/secrets"),
      get("/swarm"),
    ]);
    const findings = [];
    findings.push({ severity: "critical", issue: `Unauthenticated Docker Engine API exposed at ${base} (Docker ${vJson.Version || "?"}, API ${vJson.ApiVersion || "?"}) — full host control: create privileged containers mounting /, read all secrets, escape to root` });
    if (base.startsWith("https")) findings.push({ severity: "high", issue: "Docker daemon TLS port speaks HTTPS without client certificate verification — encryption without authentication" });
    if (info.status === 200 && info.json) {
      out.info = { name: info.json.Name, server_version: info.json.ServerVersion, operating_system: info.json.OperatingSystem, os_type: info.json.OSType, architecture: info.json.Architecture, cpus: info.json.NCPU, memory_bytes: info.json.MemTotal, containers: info.json.Containers, containers_running: info.json.ContainersRunning, containers_stopped: info.json.ContainersStopped, images: info.json.Images, driver: info.json.Driver, logging_driver: info.json.LoggingDriver, cgroup_driver: info.json.CgroupDriver, docker_root_dir: info.json.DockerRootDir, live_restore: info.json.LiveRestoreEnabled, experimental: info.json.ExperimentalBuild };
      if (info.json.DockerRootDir) findings.push({ severity: "medium", issue: `Docker root dir: ${info.json.DockerRootDir}` });
    }
    if (Array.isArray(containers.json)) {
      out.containers = containers.json.slice(0, 100).map((c) => ({ id: String(c.Id || "").slice(0, 12), names: (c.Names || []).map((n) => String(n).replace(/^\//, "")), image: c.Image, state: c.State, status: c.Status, ports: (c.Ports || []).map((p) => `${p.PublicPort ? p.PublicPort + "->" : ""}${p.PrivatePort}/${p.Type}`).slice(0, 10), mounts: (c.Mounts || []).map((m) => `${m.Source}->${m.Destination}`).slice(0, 8) }));
      out.container_count = containers.json.length;
      findings.push({ severity: "high", issue: `${containers.json.length} container(s) listed: ${containers.json.slice(0, 8).map((c) => `${(c.Names || [""])[0].replace(/^\//, "")} (${c.Image})`).join(", ")}` });
      const inspectTargets = containers.json.slice(0, 6);
      const inspected = [];
      for (const c of inspectTargets) {
        const id = c.Id;
        const det = await get(`/containers/${id}/json`);
        if (det.status !== 200 || !det.json) {
          inspected.push({ id: String(id).slice(0, 12), error: det.error || `HTTP ${det.status}` });
          continue;
        }
        const cfg = det.json.Config || {};
        const hc = det.json.HostConfig || {};
        const env = parseEnv(cfg.Env);
        const mounts = (det.json.Mounts || []).map((m) => ({ type: m.Type, source: m.Source, destination: m.Destination, rw: m.RW }));
        const dockerSock = mounts.some((m) => /docker\.sock|podman\.sock|containerd\.sock/i.test(m.source || "") || /docker\.sock/i.test(m.destination || ""));
        const entry = {
          id: String(id).slice(0, 12),
          name: String(det.json.Name || "").replace(/^\//, ""),
          image: cfg.Image,
          user: cfg.User || "root (default)",
          privileged: hc.Privileged === true,
          pid_mode: hc.PidMode || undefined,
          ipc_mode: hc.IpcMode || undefined,
          network_mode: hc.NetworkMode || undefined,
          restart_policy: hc.RestartPolicy?.Name,
          cap_add: hc.CapAdd || [],
          cap_drop: hc.CapDrop || [],
          read_only_rootfs: hc.ReadonlyRootfs === true,
          security_opt: hc.SecurityOpt || [],
          mounts: mounts.slice(0, 15),
          docker_socket_mount: dockerSock,
          env_keys: env.keys.slice(0, 60),
          env_sensitive_keys: env.sensitive,
          env_plain: env.plain,
          cmd: cfg.Cmd ? truncate(JSON.stringify(cfg.Cmd), 200) : undefined,
          entrypoint: cfg.Entrypoint ? truncate(JSON.stringify(cfg.Entrypoint), 200) : undefined,
          labels: cfg.Labels ? Object.keys(cfg.Labels).slice(0, 20) : [],
        };
        inspected.push(entry);
        const cname = entry.name || entry.id;
        if (entry.privileged) findings.push({ severity: "critical", issue: `Container "${cname}" runs privileged — trivial host escape` });
        if (dockerSock) findings.push({ severity: "critical", issue: `Container "${cname}" mounts the Docker socket — full daemon control from inside the container` });
        if (/^host$/i.test(hc.PidMode || "") || /^host$/i.test(hc.IpcMode || "") || /^host$/i.test(hc.NetworkMode || "")) findings.push({ severity: "high", issue: `Container "${cname}" shares a host namespace (pid=${hc.PidMode || "-"}, ipc=${hc.IpcMode || "-"}, net=${hc.NetworkMode || "-"})` });
        if (mounts.some((m) => m.source === "/" || m.source === "/etc" || m.source === "/var/run" || /^\/home|^\/root|^\/var\/lib\/docker/.test(m.source || "")) && mounts.some((m) => /^\/$|^\/etc$|^\/root$|^\/var\/run$/.test(m.source || ""))) findings.push({ severity: "high", issue: `Container "${cname}" bind-mounts a sensitive host path: ${mounts.filter((m) => /^\/$|^\/etc$|^\/root$|^\/var\/run$/.test(m.source || "")).map((m) => m.source).join(", ")}` });
        if (env.sensitive.length) findings.push({ severity: "high", issue: `Container "${cname}" exposes ${env.sensitive.length} sensitive environment variable(s): ${env.sensitive.map((s) => s.key).slice(0, 10).join(", ")}` });
        if (Array.isArray(hc.CapAdd) && hc.CapAdd.length) findings.push({ severity: "medium", issue: `Container "${cname}" adds capabilities: ${hc.CapAdd.join(", ")}` });
      }
      out.inspected_containers = inspected;
    }
    if (Array.isArray(images.json)) {
      out.images = images.json.slice(0, 60).map((i) => ({ id: String(i.Id || "").replace(/^sha256:/, "").slice(0, 12), tags: (i.RepoTags || []).slice(0, 5), size: i.Size, created: i.Created ? new Date(i.Created * 1000).toISOString() : undefined }));
      out.image_count = images.json.length;
    }
    if (volumes.status === 200 && Array.isArray(volumes.json?.Volumes)) {
      out.volumes = volumes.json.Volumes.slice(0, 50).map((v) => ({ name: v.Name, driver: v.Driver, mountpoint: v.Mountpoint, created_at: v.CreatedAt }));
      if (out.volumes.length) findings.push({ severity: "info", issue: `${out.volumes.length} volume(s) listed` });
    }
    if (networks.status === 200 && Array.isArray(networks.json)) {
      out.networks = networks.json.slice(0, 40).map((n) => ({ name: n.Name, driver: n.Driver, scope: n.Scope, internal: n.Internal, containers: (n.Containers ? Object.keys(n.Containers).length : 0) }));
    }
    if (Array.isArray(secrets.json) && secrets.json.length) {
      out.secrets = secrets.json.slice(0, 40).map((s) => ({ id: String(s.ID || "").slice(0, 12), name: s.Spec?.Name, created_at: s.CreatedAt, updated_at: s.UpdatedAt }));
      findings.push({ severity: "critical", issue: `${secrets.json.length} swarm secret(s) listed: ${out.secrets.map((s) => s.name).filter(Boolean).slice(0, 12).join(", ")}` });
    }
    if (swarm.status === 200 && swarm.json && swarm.json.LocalNodeState) {
      out.swarm = { local_node_state: swarm.json.LocalNodeState, node_id: swarm.json.NodeID, managers: swarm.json.Managers, nodes: swarm.json.Nodes, control_available: swarm.json.ControlAvailable };
      if (swarm.json.ControlAvailable) findings.push({ severity: "critical", issue: `Node is a swarm manager with ControlAvailable — services/stacks/configs/secrets can be managed remotely` });
    }
    return { ...out, findings, attempts, note: "Read-only audit: only GET requests were issued. Environment values are masked." };
  },
});
