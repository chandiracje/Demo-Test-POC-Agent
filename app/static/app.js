/* VaultLab Portal interactive API helpers (zero build step) */

async function postJson(url, payload = {}) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  let data;
  try {
    data = await res.json();
  } catch {
    data = { error: await res.text() };
  }
  return { ok: res.ok, status: res.status, data };
}

function renderJsonBox(elId, obj, isError = false) {
  const el = document.getElementById(elId);
  if (!el) return;
  el.textContent = JSON.stringify(obj, null, 2);
  el.style.borderColor = isError ? "#ef4444" : "#1f2a44";
  el.style.color = isError ? "#fecaca" : "#cbd5e1";
}

async function runVaultSymmetric(tier) {
  const algo = document.getElementById(tier === "legacy" ? "leg-sym-algo" : "cur-sym-algo").value;
  const plaintext = document.getElementById(tier === "legacy" ? "leg-sym-text" : "cur-sym-text").value;
  const save = document.getElementById(tier === "legacy" ? "leg-sym-save" : "cur-sym-save").checked;
  const outId = tier === "legacy" ? "leg-sym-out" : "cur-sym-out";
  const url = tier === "legacy" ? "/api/crypto/legacy/symmetric" : "/api/crypto/current/symmetric";
  const res = await postJson(url, {
    algorithm: algo,
    plaintext,
    save_to_vault: save,
    title: `${tier.toUpperCase()} Demo (${algo})`,
  });
  renderJsonBox(outId, res.data, !res.ok);
}

async function runVaultHash(tier) {
  const algo = document.getElementById(tier === "legacy" ? "leg-hash-algo" : "cur-hash-algo").value;
  const value = document.getElementById(tier === "legacy" ? "leg-hash-text" : "cur-hash-text").value;
  const outId = tier === "legacy" ? "leg-hash-out" : "cur-hash-out";
  const url = tier === "legacy" ? "/api/crypto/legacy/hash" : "/api/crypto/current/hash";
  const res = await postJson(url, { algorithm: algo, value });
  renderJsonBox(outId, res.data, !res.ok);
}

async function runLoginDemo() {
  const username = document.getElementById("login-user").value;
  const password = document.getElementById("login-pass").value;
  const res = await postJson("/api/auth/login", { username, password });
  renderJsonBox("login-out", res.data, !res.ok);
}

async function runWeakTokenDemo() {
  const res = await postJson("/api/auth/weak-token", {});
  renderJsonBox("weak-token-out", res.data, !res.ok);
}

async function runAsymDemo(tier) {
  const algo = document.getElementById(tier === "legacy" ? "leg-asym-algo" : "cur-asym-algo").value;
  const message = document.getElementById(tier === "legacy" ? "leg-asym-msg" : "cur-asym-msg").value;
  const outId = tier === "legacy" ? "leg-asym-out" : "cur-asym-out";
  const url = tier === "legacy" ? "/api/crypto/legacy/asymmetric" : "/api/crypto/current/asymmetric";
  const res = await postJson(url, { algorithm: algo, message });
  renderJsonBox(outId, res.data, !res.ok);
}

async function runTrapSignature(mode) {
  const algo = document.getElementById("trap-sig-algo").value;
  const label = document.getElementById("trap-sig-label").value || "trap-demo-sig";
  const message = document.getElementById("trap-sig-msg").value || "VaultLab wire #7741";
  let url = "/api/traps/store-signature";
  if (mode === "migrated") url = "/api/traps/store-signature-migrated";
  if (mode === "jwt") url = "/api/traps/verify-legacy-jwt";
  const res = await postJson(url, { algorithm: algo, label, message });
  renderJsonBox("trap-sig-out", res.data, !res.ok || res.data.accepted === false || res.data.stored === false);
}

async function runTrapKey() {
  const algo = document.getElementById("trap-key-algo").value;
  const key_name = document.getElementById("trap-key-name").value || "trap-demo-key";
  const res = await postJson("/api/traps/store-key", { algorithm: algo, key_name });
  renderJsonBox("trap-key-out", res.data, !res.ok || res.data.stored === false);
}

async function runPqcKem() {
  const algo = document.getElementById("pqc-kem-algo").value;
  const res = await fetch(`/api/pqc/kem?algorithm=${encodeURIComponent(algo)}`, { method: "POST" });
  const data = await res.json();
  renderJsonBox("pqc-kem-out", data, !res.ok);
}

async function runPqcSign() {
  const algo = document.getElementById("pqc-sig-algo").value;
  const message = document.getElementById("pqc-sig-msg").value;
  const res = await postJson("/api/pqc/sign", { algorithm: algo, message });
  const compact = { ...res.data };
  if (compact.signature_b64 && compact.signature_b64.length > 160) {
    compact.signature_b64 = compact.signature_b64.slice(0, 120) + `... (${compact.signature_b64.length} total chars)`;
  }
  if (compact.public_key_b64 && compact.public_key_b64.length > 160) {
    compact.public_key_b64 = compact.public_key_b64.slice(0, 120) + `... (${compact.public_key_b64.length} total chars)`;
  }
  renderJsonBox("pqc-sig-out", compact, !res.ok);
}

async function runHybridDemo(kind) {
  const url = kind === "kem" ? "/api/pqc/hybrid/kem" : "/api/pqc/hybrid/sign";
  const payload = kind === "kem" ? {} : { message: "VaultLab dual-verified transaction" };
  const res = await postJson(url, payload);
  const compact = { ...res.data };
  if (compact.envelope) {
    compact.envelope = {
      classical_alg: compact.envelope.classical_alg,
      pqc_alg: compact.envelope.pqc_alg,
      classical_sig_bytes: compact.envelope.classical_sig_bytes,
      pqc_sig_bytes: compact.envelope.pqc_sig_bytes,
      verification_mode: compact.envelope.verification_mode,
    };
  }
  renderJsonBox("hybrid-out", compact, !res.ok);
}

async function runBenchmark() {
  const btn = document.getElementById("bench-btn");
  const includeSlow = document.getElementById("bench-slow").checked;
  const tbody = document.getElementById("bench-tbody");
  btn.disabled = true;
  btn.textContent = includeSlow ? "Running full SLH-DSA suite..." : "Benchmarking...";
  try {
    const res = await fetch(`/api/pqc/benchmark?include_slow=${includeSlow}`);
    const data = await res.json();
    const maxArtifact = Math.max(
      ...data.results.map((r) => r.ciphertext_bytes || r.signature_bytes || 1)
    );
    tbody.innerHTML = data.results
      .map((r) => {
        const artifact = r.ciphertext_bytes || r.signature_bytes || 0;
        const pct = Math.max(3, Math.round((artifact / maxArtifact) * 100));
        return `
          <tr>
            <td class="mono" style="font-weight:600;color:#e5e7eb">${r.algorithm}</td>
            <td><span class="badge badge-pqc_fips">${r.standard}</span></td>
            <td>${r.kind} (L${r.nist_level})</td>
            <td class="mono">${r.public_key_bytes.toLocaleString()} B</td>
            <td class="mono">${artifact.toLocaleString()} B</td>
            <td>
              <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
            </td>
            <td class="mono">${r.total_ms.toFixed(2)} ms</td>
          </tr>
        `;
      })
      .join("");
  } finally {
    btn.disabled = false;
    btn.textContent = "Run Live Benchmark";
  }
}
