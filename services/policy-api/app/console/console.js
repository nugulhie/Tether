// Tether web admin console (ADR 0002, B1). Calls the admin API with the person's own bearer token, kept in this
// tab only (sessionStorage). Every value from the server is set as text, never as markup.
"use strict";
{
  const $ = (id) => document.getElementById(id);
  const KEY = "tether-console-token";
  let auth = null; // {token, expires_at, user_id}
  let config = { mode: "oidc" };
  let overview = null;
  let polling = null;

  // --- small helpers -------------------------------------------------------------
  function el(tag, props, ...kids) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (v === undefined || v === null || v === false) continue;
      if (k === "class") e.className = v;
      else if (k === "text") e.textContent = String(v);
      else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
      else e.setAttribute(k, v === true ? "" : String(v));
    }
    for (const kid of kids.flat()) if (kid !== null && kid !== undefined) e.append(kid instanceof Node ? kid : String(kid));
    return e;
  }
  const time = (iso) => {
    if (!iso) return "";
    const d = typeof iso === "number" ? new Date(iso * 1000) : new Date(iso);
    return isNaN(d) ? String(iso) : d.toLocaleString("ko-KR", { dateStyle: "short", timeStyle: "short" });
  };
  const num = (n) => Number(n || 0).toLocaleString("ko-KR");
  // Initials on a tone picked from the name, as in the catalog's window.
  function avatar(name) {
    const s = String(name || "?");
    let h = 0;
    for (const ch of s) h = (h * 31 + ch.codePointAt(0)) >>> 0;
    return el("span", { class: "avatar", "data-tone": String(h % 5 + 1), "aria-hidden": "true", text: [...s][0].toUpperCase() });
  }
  const person = (name) => el("span", { class: "person" }, avatar(name), el("span", { text: name || "" }));
  function detailText(body, status) {
    const d = body && body.detail;
    if (typeof d === "string") return d;
    if (Array.isArray(d)) return d.map((x) => x.msg || JSON.stringify(x)).join("; ");
    if (d && typeof d === "object") return d.message || (Array.isArray(d.errors) && d.errors.join("; ")) || JSON.stringify(d);
    return `HTTP ${status}`;
  }
  function flash(text, error) {
    const f = $("flash");
    f.textContent = text;
    f.className = error ? "flash error" : "flash";
    f.hidden = false;
    clearTimeout(flash.t);
    flash.t = setTimeout(() => { f.hidden = true; }, error ? 12000 : 5000);
  }

  class ApiError extends Error {
    constructor(status, body) { super(detailText(body, status)); this.status = status; this.body = body; }
  }
  async function api(method, path, body, { bearer = true } = {}) {
    const headers = { Accept: "application/json" };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (bearer && auth) headers.Authorization = `Bearer ${auth.token}`;
    const r = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: "same-origin" });
    let data = null;
    try { data = await r.json(); } catch { data = null; }
    if (r.status === 401 && bearer && auth) { signOut("로그인이 만료되었습니다. 다시 로그인하세요."); throw new ApiError(401, data); }
    if (!r.ok) throw new ApiError(r.status, data);
    return data;
  }

  // A confirmation that asks for the reason the audit record keeps.
  function confirmAction(title, text, { danger = false, reason = true, ok = "확인" } = {}) {
    const d = $("confirm");
    $("confirm-title").textContent = title;
    $("confirm-text").textContent = text;
    const input = $("confirm-reason");
    input.value = "";
    input.required = reason;
    input.hidden = !reason;
    input.previousElementSibling.hidden = !reason; // its label
    const btn = $("confirm-ok");
    btn.textContent = ok;
    btn.className = danger ? "btn btn--danger" : "btn";
    return new Promise((resolve) => {
      d.addEventListener("close", () => {
        resolve(d.returnValue === "ok" && (!reason || input.value.trim()) ? input.value.trim() || "-" : null);
      }, { once: true });
      d.showModal();
      if (reason) input.focus();
    });
  }

  // --- sign-in ---------------------------------------------------------------------
  function save(a) {
    auth = a;
    try { sessionStorage.setItem(KEY, JSON.stringify(a)); } catch { /* private mode: this page view only */ }
  }
  function load() {
    try { auth = JSON.parse(sessionStorage.getItem(KEY) || "null"); } catch { auth = null; }
    if (auth && auth.expires_at && auth.expires_at * 1000 < Date.now() + 30000) auth = null;
  }
  function signOut(message) {
    auth = null;
    try { sessionStorage.removeItem(KEY); } catch { /* ignore */ }
    if (polling) { clearTimeout(polling); polling = null; }
    showLogin(message);
  }

  function showOnly(id) {
    for (const v of document.querySelectorAll(".view")) v.hidden = v.id !== id;
    for (const a of document.querySelectorAll("#nav a")) {
      if (a.getAttribute("href") === `#${id}`) {
        a.setAttribute("aria-current", "page");
        $("crumb-page").textContent = a.firstChild.nextSibling.textContent.trim();
      } else a.removeAttribute("aria-current");
    }
  }

  function showLogin(message) {
    for (const id of ["nav", "logout", "who", "crumb"]) $(id).hidden = true;
    $("me").textContent = "";
    showOnly("login");
    $("login-device").hidden = true; $("login-dev").hidden = true; $("login-start").hidden = true;
    const text = $("login-text");
    if (config.mode === "mtls") {
      text.textContent = message || "이 브라우저에 설치된 개인 인증서로 로그인합니다.";
      $("login-start").textContent = "인증서로 로그인";
      $("login-start").hidden = false;
    } else if (config.mode === "dev") {
      text.textContent = message || "개발 모드입니다. 토큰을 직접 입력합니다.";
      $("login-dev").hidden = false;
    } else {
      text.textContent = message || "회사 계정으로 로그인합니다. 시작하면 코드가 나옵니다.";
      $("login-start").textContent = "회사 계정으로 로그인";
      $("login-start").hidden = false;
    }
  }

  async function loginStart() {
    $("login-start").disabled = true;
    try {
      if (config.mode === "mtls") {
        const t = await api("POST", "/v1/auth/token", undefined, { bearer: false });
        save({ token: t.token, expires_at: t.expires_at, user_id: t.user_id });
        await enter();
        return;
      }
      const a = await api("POST", "/v1/auth/device/start", undefined, { bearer: false });
      const link = $("device-link");
      link.href = a.verification_uri_complete || a.verification_uri;
      link.textContent = a.verification_uri;
      $("device-code").textContent = a.user_code;
      $("login-device").hidden = false;
      $("login-start").hidden = true;
      $("login-text").textContent = "로그인을 기다리는 중입니다.";
      let interval = Math.max(a.interval || 5, 2);
      const deadline = Date.now() + (a.expires_in || 600) * 1000;
      const poll = async () => {
        if (Date.now() > deadline) { showLogin("코드가 만료되었습니다. 다시 시작하세요."); return; }
        try {
          const t = await api("POST", "/v1/auth/device/token", { device_code: a.device_code }, { bearer: false });
          polling = null;
          save({ token: t.token, expires_at: t.expires_at, user_id: t.user_id });
          await enter();
        } catch (e) {
          if (e.status === 428) {
            if (e.message === "slow_down") interval += 5;
            polling = setTimeout(poll, interval * 1000);
          } else {
            showLogin(`로그인하지 못했습니다: ${e.message}`);
          }
        }
      };
      polling = setTimeout(poll, interval * 1000);
    } catch (e) {
      showLogin(e.status === 401 || e.status === 403
        ? "인증서가 없거나 받아들여지지 않았습니다. 관리자에게 받은 인증서를 이 브라우저에 설치하세요."
        : `로그인하지 못했습니다: ${e.message}`);
    } finally {
      $("login-start").disabled = false;
    }
  }

  async function enter() {
    let me;
    try { me = await api("GET", "/v1/auth/whoami"); } catch (e) { if (e.status !== 401) showLogin(`로그인하지 못했습니다: ${e.message}`); return; }
    if (!me.admin) { signOut(`${me.user_id}은(는) 관리자가 아닙니다. 관리자 계정으로 로그인하세요.`); return; }
    $("me").textContent = me.user_id;
    $("me-avatar").replaceWith(Object.assign(avatar(me.user_id), { id: "me-avatar" }));
    for (const id of ["nav", "logout", "who", "crumb"]) $(id).hidden = false;
    route();
    if ((location.hash || "#overview") !== "#overview") api("GET", "/v1/admin/overview").then(counts, () => {});
  }

  // --- views -----------------------------------------------------------------------
  const VIEWS = { overview: showOverview, jobs: showJobs, sessions: showSessions, audit: () => showAudit(true), usage: showUsage };
  function route() {
    if (!auth) return;
    const id = (location.hash || "#overview").slice(1);
    const view = VIEWS[id] ? id : "overview";
    $("flash").hidden = true;
    showOnly(view);
    VIEWS[view]().catch((e) => { if (e.status !== 401) flash(`불러오지 못했습니다: ${e.message}`, true); });
  }

  // The sidebar's counts: what waits on an administrator gets the accent.
  function counts(o) {
    overview = o;
    const jobs = $("count-jobs"), sessions = $("count-sessions");
    jobs.textContent = o.jobs_pending ? String(o.jobs_pending) : "";
    jobs.className = o.jobs_pending ? "is-due" : "";
    sessions.textContent = o.sessions_active ? String(o.sessions_active) : "";
  }

  async function showOverview() {
    const o = await api("GET", "/v1/admin/overview");
    counts(o);
    const tile = (n, label, href, due) => el("a", { class: due ? "tile is-due" : "tile", href }, el("b", { text: n }), el("span", { text: label }));
    $("tiles").replaceChildren(
      tile(num(o.sessions_active), "진행 중인 세션", "#sessions"),
      tile(num(o.jobs_pending), "승인 대기 작업", "#jobs", o.jobs_pending > 0),
      tile(num(o.bypasses.length), "가드레일 긴급 해제", "#overview", o.bypasses.length > 0),
      tile(num(o.holds_open), "법적 보존 명령", "#overview"),
    );
    const c = o.audit_chain || {};
    $("chain").textContent = c.ok === true ? `정상 (이벤트 ${num(c.events)}개, ${time(c.checked)} 검증)`
      : c.ok === false ? "불일치: 기록이 바뀌었거나 지워졌습니다. 운영 문서 7절을 따르세요." : "아직 검증하지 않았습니다.";
    $("bundle").textContent = o.bundle
      ? `번들 ${o.bundle.serial} (${o.bundle.signed ? "서명됨" : "서명 없음"}, 커밋 ${o.bundle.git_commit || "-"}, ${time(o.bundle.loaded_at)})`
      : "게시된 정책이 없습니다.";
    $("policies").replaceChildren(...o.policies.map((p) => el("li", {}, el("span", { class: "mono", text: `${p.id}@${p.version}` }), el("span", { class: "muted", text: p.description || "" }))));
    const tbody = $("bypasses").querySelector("tbody");
    tbody.replaceChildren(...o.bypasses.map((b) => el("tr", {},
      el("td", { text: b.scope }), el("td", { text: b.target || "전체" }), el("td", { text: b.reason }),
      el("td", {}, person(b.created_by)), el("td", { class: "sub", text: time(b.expires_at) }),
      el("td", { class: "num" }, el("button", { class: "btn btn--ghost btn--sm", onclick: () => endBypass(b) }, "지금 종료")))));
    $("bypasses").hidden = !o.bypasses.length;
    $("bypass-empty").hidden = !!o.bypasses.length;
  }

  async function endBypass(b) {
    const reason = await confirmAction("긴급 해제 종료", `${b.scope} ${b.target || ""} 긴급 해제를 지금 끝내고 가드레일을 다시 켭니다.`);
    if (!reason) return;
    try {
      await api("DELETE", `/v1/admin/guardrails/bypass/${encodeURIComponent(b.id)}?reason=${encodeURIComponent(reason)}`);
      flash("긴급 해제를 끝냈습니다.");
    } catch (e) { flash(`끝내지 못했습니다: ${e.message}`, true); }
    showOverview().catch(() => {});
  }

  async function checkChain() {
    $("chain").textContent = "검증하는 중입니다.";
    try {
      const r = await api("GET", "/v1/admin/audit/chain");
      $("chain").textContent = r.ok ? `정상 (이벤트 ${num(r.events)}개, 머리 ${String(r.head_hash || "").slice(0, 16)}…)`
        : `불일치: ${r.error || r.reason || JSON.stringify(r)}`;
    } catch (e) { $("chain").textContent = `검증하지 못했습니다: ${e.message}`; }
  }

  async function showJobs() {
    const status = $("job-status").value;
    const r = await api("GET", `/v1/agent/jobs${status ? `?status=${encodeURIComponent(status)}` : ""}`);
    const list = $("job-list");
    if (!r.jobs.length) { list.replaceChildren(el("div", { class: "panel" }, el("p", { class: "empty", text: "해당하는 작업이 없습니다." }))); return; }
    const chip = { pending: "chip chip--wait", approved: "chip chip--ok", rejected: "chip chip--fail", disabled: "chip" };
    const statusName = { pending: "승인 대기", approved: "승인됨", rejected: "거절됨", disabled: "중지됨" };
    list.replaceChildren(...r.jobs.map((j) => {
      const actions = [];
      if (j.status === "pending") {
        actions.push(el("button", { class: "btn", onclick: () => decide(j, "approve") }, "승인"),
                     el("button", { class: "btn btn--ghost", onclick: () => decide(j, "reject") }, "거절"));
      }
      if (j.status === "pending" || j.status === "approved") actions.push(el("button", { class: "btn btn--ghost", onclick: () => decide(j, "disable") }, "중지"));
      return el("article", { class: "panel job" },
        el("div", { class: "job__head" }, el("h2", { text: j.name }), el("span", { class: chip[j.status] || "chip", text: statusName[j.status] || j.status })),
        el("dl", {},
          el("dt", { text: "요청한 사람" }), el("dd", {}, person(j.owner)),
          el("dt", { text: "저장소" }), el("dd", { class: "mono", text: j.repo }),
          el("dt", { text: "환경·모델" }), el("dd", { text: `${j.environment} · ${j.model}` }),
          el("dt", { text: "실행" }), el("dd", { text: `${j.interval_minutes ? `${j.interval_minutes}분마다` : "사람이 실행할 때만"}, 한 번에 최대 ${Math.round(j.max_runtime_seconds / 60)}분` }),
          el("dt", { text: "요청 시각" }), el("dd", { text: time(j.requested_at) }),
          j.decided_by ? [el("dt", { text: "결정" }), el("dd", { text: `${j.decided_by}, ${time(j.decided_at)}: ${j.decision_reason || ""}` })] : null),
        el("pre", { text: j.task }),
        el("div", { class: "row" }, actions));
    }));
  }

  async function decide(job, action) {
    const names = { approve: "승인", reject: "거절", disable: "중지" };
    const reason = await confirmAction(`작업 ${names[action]}`, `${job.owner}의 "${job.name}" 작업을 ${names[action]}합니다.`, { danger: action !== "approve", ok: names[action] });
    if (!reason) return;
    try {
      await api("POST", `/v1/admin/agent/jobs/${encodeURIComponent(job.id)}/${action}`, { reason });
      flash(`작업을 ${names[action]}했습니다.`);
    } catch (e) { flash(`${names[action]}하지 못했습니다: ${e.message}`, true); }
    showJobs().catch(() => {});
    api("GET", "/v1/admin/overview").then(counts, () => {});
  }

  async function showSessions() {
    const user = $("session-user").value.trim();
    const r = await api("GET", `/v1/admin/sessions${user ? `?user_id=${encodeURIComponent(user)}` : ""}`);
    const tbody = $("session-table").querySelector("tbody");
    tbody.replaceChildren(...r.sessions.map((s) => el("tr", {},
      el("td", {}, person(s.user_id)), el("td", { text: s.job_id ? `${s.agent} (작업)` : s.agent }),
      el("td", { class: "mono sub", text: s.repo }), el("td", { class: "sub", text: `${s.policy} · ${s.environment}` }),
      el("td", { class: "sub", text: time(s.created_at) }), el("td", { class: "sub", text: time(s.expires_at) }),
      el("td", { class: "num" }, el("button", { class: "btn btn--danger btn--sm", onclick: () => revoke({ session_id: s.session_id }, `${s.user_id}의 세션 하나`) }, "차단")))));
    $("session-table").hidden = !r.sessions.length;
    $("session-empty").hidden = !!r.sessions.length;
  }

  async function revoke(selector, what, reason) {
    if (!reason) {
      reason = await confirmAction("긴급 차단", `대상: ${what}. 세션이 끊기고 샌드박스가 지워지며, 되돌릴 수 없습니다.`, { danger: true, ok: "차단" });
      if (!reason) return;
    }
    try {
      const r = await api("POST", "/v1/admin/revoke", { ...selector, reason });
      flash(`차단했습니다: 세션 ${num(r.revoked_sessions)}개, 샌드박스 ${num((r.sandboxes_deleted || []).length)}개.`);
    } catch (e) {
      // 502 with a result: only part of it was done; the rest is finished by hand (docs/incident-response.md).
      // 404: the page was not opened through tls-front, which sends this route to the orchestrator.
      // Other 5xx: the orchestrator cannot be reached.
      const partial = e.status === 502 && e.body && e.body.detail && typeof e.body.detail === "object";
      flash(partial ? `일부만 차단했습니다. 나머지는 직접 처리해야 합니다(운영 문서 사고 대응): ${e.message}`
        : e.status === 404 ? "긴급 차단 경로가 없습니다. 이 화면을 서버 주소(https://서버/admin/)로 열었는지 확인하세요."
        : e.status >= 500 ? `오케스트레이터에 닿지 못했습니다(${e.status}). 차단되지 않았습니다. 서버에서 tether-admin compose ps로 상태를 확인하세요.`
        : `차단하지 못했습니다: ${e.message}`, true);
    }
    showSessions().catch(() => {});
  }

  async function revokeForm(ev) {
    ev.preventDefault();
    const kind = $("revoke-kind").value, target = $("revoke-target").value.trim(), reason = $("revoke-reason").value.trim();
    if (kind !== "all" && !target) { flash("차단할 대상을 입력하세요.", true); return; }
    if (!reason) { flash("이유를 입력하세요.", true); return; }
    const what = kind === "all" ? "모든 사람의 모든 세션" : `${{ user_id: "사람", session_id: "세션", job_id: "작업" }[kind]} ${target}`;
    const ok = await confirmAction("긴급 차단", `대상: ${what}. 세션이 끊기고 샌드박스가 지워지며, 되돌릴 수 없습니다. 이유: ${reason}`, { danger: true, reason: false, ok: "차단" });
    if (ok === null) return;
    await revoke(kind === "all" ? { all: true } : { [kind]: target }, what, reason);
    $("revoke-reason").value = "";
  }

  // One line for the 내용 column: the event's own message, else the fields people look for first.
  function summary(e) {
    if (e.message && e.message !== e.event_type) return e.message;
    const d = e.data || {};
    const parts = [d.model, d.provider && d.status ? `${d.provider} ${d.status}` : d.provider, d.limit && `한도: ${d.limit}`,
      d.rule, d.repo, d.reason].filter((x) => x !== undefined && x !== null && x !== "");
    return parts.join(" · ");
  }

  let auditNext = null;
  async function showAudit(fresh) {
    const params = new URLSearchParams({ limit: "100" });
    const type = $("audit-type").value.trim(), user = $("audit-user").value.trim();
    if (type) params.set("event_type", type);
    if (user) params.set("user_id", user);
    if (!fresh && auditNext) params.set("before_id", String(auditNext));
    const r = await api("GET", `/v1/admin/audit/events?${params}`);
    const tbody = $("audit-table").querySelector("tbody");
    const rows = r.events.map((e) => el("tr", {},
      el("td", { class: "num", text: e.id }), el("td", { class: "sub", text: time(e.time) }), el("td", { class: "mono", text: e.event_type }),
      el("td", {}, e.user_id ? person(e.user_id) : null), el("td", {}, el("span", { class: e.success ? "chip chip--ok" : "chip chip--fail", text: e.success ? "성공" : "실패" })),
      el("td", {}, el("div", { text: summary(e) }),
        el("details", {}, el("summary", { text: "자세히" }), el("pre", { class: "mono", text: JSON.stringify({ session: e.session_id, ...e.data, hash: e.hash }, null, 2) })))));
    if (fresh) tbody.replaceChildren(...rows); else tbody.append(...rows);
    auditNext = r.next_before_id;
    $("audit-more").hidden = !auditNext;
  }

  async function showUsage() {
    if (!overview) overview = await api("GET", "/v1/admin/overview");
    const input = $("usage-day");
    if (!input.value) input.value = overview.usage_today;
    const r = await api("GET", `/v1/admin/llm/usage?day=${encodeURIComponent(input.value)}`);
    $("usage-tz").textContent = `하루 기준: ${r.timezone}`;
    const tbody = $("usage-table").querySelector("tbody");
    tbody.replaceChildren(...r.users.map((u) => el("tr", {},
      el("td", {}, person(u.user_id)), el("td", { class: "num", text: num(u.requests) }), el("td", { class: "num", text: num(u.tokens) }),
      el("td", { class: "sub", text: Object.entries(u.providers).map(([k, v]) => `${k} ${num(v.requests)} / ${num(v.tokens)}`).join(", ") }))));
    $("usage-table").hidden = !r.users.length;
    $("usage-empty").hidden = !!r.users.length;
  }

  // --- wiring --------------------------------------------------------------------------
  $("login-start").addEventListener("click", loginStart);
  $("login-dev").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const t = $("dev-token").value.trim();
    if (!t) return;
    save({ token: t, expires_at: null, user_id: null });
    enter();
  });
  $("logout").addEventListener("click", () => signOut("로그아웃했습니다."));
  $("chain-check").addEventListener("click", checkChain);
  $("job-status").addEventListener("change", () => showJobs().catch((e) => flash(e.message, true)));
  $("session-refresh").addEventListener("click", () => showSessions().catch((e) => flash(e.message, true)));
  $("session-user").addEventListener("keydown", (ev) => { if (ev.key === "Enter") showSessions().catch((e) => flash(e.message, true)); });
  $("revoke-form").addEventListener("submit", revokeForm);
  $("revoke-kind").addEventListener("change", () => { $("revoke-target").disabled = $("revoke-kind").value === "all"; });
  $("audit-search").addEventListener("click", () => showAudit(true).catch((e) => flash(e.message, true)));
  for (const id of ["audit-type", "audit-user"]) $(id).addEventListener("keydown", (ev) => { if (ev.key === "Enter") showAudit(true).catch((e) => flash(e.message, true)); });
  $("audit-more").addEventListener("click", () => showAudit(false).catch((e) => flash(e.message, true)));
  $("usage-day").addEventListener("change", () => showUsage().catch((e) => flash(e.message, true)));
  window.addEventListener("hashchange", route);

  (async () => {
    try { config = await api("GET", "/v1/auth/config", undefined, { bearer: false }); } catch { /* keep oidc */ }
    load();
    if (auth) await enter(); else showLogin();
  })();
}
