"""Self-contained single-file HTML5 Trajectory Replay Exporter.

Generates an offline-viewable interactive HTML report containing KPI cards (tokens, KV-Cache hit rate,
USD cost, latency), collapsible tool call/output cards with diff highlighting, and a Trace waterfall chart.
Zero external CDN dependencies—double-click anywhere to replay.
"""

from __future__ import annotations

import html
import json
from typing import Any

from forge_agent.core.redaction import redact_text


def _esc(val: Any) -> str:
    return html.escape(redact_text(str(val if val is not None else "")), quote=True)


def _render_diff_or_code(text: str) -> str:
    # Redact the full, unsplit string FIRST so multi-line PEM private keys and secrets are scrubbed before line splitting!
    safe_text = redact_text(text)
    lines = safe_text.splitlines()
    if any(ln.startswith(("@@ ", "+++ ", "--- ")) for ln in lines[:12]):
        rendered = []
        for ln in lines:
            e = html.escape(ln, quote=True)
            if ln.startswith("+") and not ln.startswith("+++"):
                rendered.append(f'<span class="d-add">{e}</span>')
            elif ln.startswith("-") and not ln.startswith("---"):
                rendered.append(f'<span class="d-del">{e}</span>')
            elif ln.startswith("@@"):
                rendered.append(f'<span class="d-hunk">{e}</span>')
            else:
                rendered.append(e)
        return "\n".join(rendered)
    return html.escape(safe_text, quote=True)


def render_session_replay_html(
    session: dict[str, Any],
    messages: list[dict[str, Any]],
    traces: list[dict[str, Any]],
    stats: dict[str, Any],
    checkpoints: list[dict[str, Any]] | None = None,
) -> str:
    """Render a complete standalone interactive HTML replay for a ForgeAgent session."""
    title = _esc(session.get("title") or session.get("id") or "ForgeAgent Replay")
    sid = _esc(session.get("id") or "")
    ws = _esc(session.get("workspace") or "")
    model = _esc(f"{session.get('provider', '')} / {session.get('model', '')}")
    sandbox = _esc(session.get("sandbox_mode") or "local")

    total_tokens = int(stats.get("total_tokens", 0) or 0)
    kv = stats.get("cache_hit_rate")
    cache_rate = f"{float(kv):.2f}%" if kv is not None else "N/A"
    cost_usd = float(stats.get("estimated_cost_usd", 0.0) or 0.0)
    total_ms = sum(int(t.get("latency_ms", 0) or 0) for t in traces)
    cp_count = len(checkpoints or [])

    # Build timeline turns HTML
    timeline_blocks: list[str] = []
    for m in messages:
        role = m.get("role", "")
        seq = m.get("seq", "")
        content = (m.get("content") or "").strip()
        if role == "user":
            timeline_blocks.append(
                f'<section class="card card-user">'
                f'<div class="card-head"><span class="badge user">USER #{_esc(seq)}</span></div>'
                f'<div class="prose">{_esc(content)}</div>'
                f'</section>'
            )
        elif role == "assistant":
            tc_html = ""
            tcs = m.get("tool_calls") or []
            if tcs:
                pills = []
                for tc in tcs:
                    fn = (tc.get("function") or {}) if isinstance(tc, dict) else {}
                    tname = _esc(fn.get("name") or "tool")
                    safe_args = redact_text(str(fn.get("arguments") or ""))
                    targs = html.escape(safe_args[:600], quote=True)
                    pills.append(
                        f'<details class="tool-call"><summary><code>{tname}</code></summary>'
                        f'<pre class="code">{targs}</pre></details>'
                    )
                tc_html = '<div class="tc-list">' + "".join(pills) + "</div>"
            body_html = f'<div class="prose">{_esc(content)}</div>' if content else ""
            timeline_blocks.append(
                f'<section class="card card-assistant">'
                f'<div class="card-head"><span class="badge assistant">FORGEAGENT #{_esc(seq)}</span></div>'
                f'{body_html}{tc_html}'
                f'</section>'
            )
        elif role == "tool":
            tname = _esc(m.get("name") or "tool")
            safe_content = redact_text(content)
            clipped = safe_content[:8000] + ("\n... [truncated]" if len(safe_content) > 8000 else "")
            timeline_blocks.append(
                f'<details class="card card-tool">'
                f'<summary><span class="badge tool">TOOL OUTPUT</span> <code>{tname}</code> '
                f'<span class="muted">({len(safe_content)} chars)</span></summary>'
                f'<pre class="code">{_render_diff_or_code(clipped)}</pre>'
                f'</details>'
            )
        elif role == "system":
            safe_sys = redact_text(content)
            first_ln = safe_sys.splitlines()[0] if safe_sys else ""
            timeline_blocks.append(
                f'<details class="card card-sys">'
                f'<summary><span class="badge sys">SYSTEM</span> {html.escape(first_ln[:120], quote=True)}</summary>'
                f'<pre class="code">{html.escape(safe_sys[:4000], quote=True)}</pre>'
                f'</details>'
            )

    # Build Trace waterfall rows
    max_lat = max(1, max((int(t.get("latency_ms", 0) or 0) for t in traces), default=1))
    trace_rows: list[str] = []
    for t in traces:
        lat = int(t.get("latency_ms", 0) or 0)
        pct = max(2, int((lat / max_lat) * 100))
        kind = _esc(t.get("kind") or "tool")
        name = _esc(t.get("name") or "")
        status = _esc(t.get("status") or "ok")
        ptok = int(t.get("prompt_tokens", 0) or 0)
        ctok = int(t.get("completion_tokens", 0) or 0)
        tok_str = f"{ptok + ctok} tok" if (ptok + ctok) else ""
        bar_cls = "bar-err" if status in {"error", "failed"} else f"bar-{kind}"
        trace_rows.append(
            f'<tr>'
            f'<td><code>#{_esc(t.get("step", 0))}</code></td>'
            f'<td><span class="kind kind-{kind}">{kind}</span></td>'
            f'<td><code>{name}</code></td>'
            f'<td><div class="wf-track"><div class="wf-bar {bar_cls}" style="width:{pct}%"></div></div></td>'
            f'<td class="num">{lat} ms</td>'
            f'<td class="num muted">{tok_str}</td>'
            f'</tr>'
        )

    waterfall_html = (
        '<table><thead><tr><th>Step</th><th>Kind</th><th>Span</th><th>Latency Waterfall</th>'
        '<th class="num">Duration</th><th class="num">Tokens</th></tr></thead>'
        f'<tbody>{"".join(trace_rows)}</tbody></table>'
        if trace_rows
        else '<p class="muted">No trace spans recorded for this session.</p>'
    )

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{title} — ForgeAgent Replay</title>
<style>
  :root {{
    --bg: #f8f7f4; --surface: #ffffff; --border: #e5e2dc; --text: #1c1917;
    --muted: #6b665e; --accent: #c96442; --ok: #059669; --err: #dc2626;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: var(--bg); color: var(--text); line-height: 1.55; }}
  .wrap {{ max-width: 1020px; margin: 0 auto; padding: 28px 20px 64px; }}
  header {{ background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 20px 24px; margin-bottom: 18px; }}
  h1 {{ margin: 0 0 6px; font-size: 20px; font-weight: 650; }}
  .meta {{ font-size: 12.5px; color: var(--muted); display: flex; flex-wrap: wrap; gap: 14px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin-top: 16px; }}
  .kpi {{ background: var(--bg); border: 1px solid var(--border); border-radius: 10px; padding: 10px 12px; }}
  .kpi .k {{ font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }}
  .kpi .v {{ font-size: 18px; font-weight: 700; font-family: var(--mono); margin-top: 2px; }}
  .tabs {{ display: flex; gap: 8px; margin-bottom: 14px; }}
  .tab {{ padding: 7px 14px; border-radius: 999px; border: 1px solid var(--border); background: var(--surface); cursor: pointer; font-size: 13px; font-weight: 500; }}
  .tab.active {{ background: var(--text); color: #fff; border-color: var(--text); }}
  .pane {{ display: none; }}
  .pane.active {{ display: block; }}
  .card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; margin-bottom: 10px; }}
  .card-user {{ border-left: 3px solid var(--accent); }}
  .card-assistant {{ border-left: 3px solid #2563eb; }}
  .card-tool, .card-sys {{ padding: 10px 14px; }}
  .card-head {{ margin-bottom: 8px; }}
  .badge {{ display: inline-block; font-size: 11px; font-weight: 600; padding: 2px 7px; border-radius: 6px; font-family: var(--mono); }}
  .badge.user {{ background: #feece6; color: var(--accent); }}
  .badge.assistant {{ background: #e8f0fe; color: #1d4ed8; }}
  .badge.tool {{ background: #ecfdf5; color: var(--ok); }}
  .badge.sys {{ background: #f3f4f6; color: var(--muted); }}
  .prose {{ white-space: pre-wrap; word-break: break-word; font-size: 14px; }}
  .code {{ background: #faf9f7; border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; font-family: var(--mono); font-size: 12px; overflow-x: auto; white-space: pre-wrap; margin: 8px 0 0; }}
  .d-add {{ color: #047857; background: #ecfdf5; display: inline-block; width: 100%; }}
  .d-del {{ color: #b91c1c; background: #fef2f2; display: inline-block; width: 100%; }}
  .d-hunk {{ color: #2563eb; font-weight: 600; }}
  .tc-list {{ margin-top: 8px; display: flex; flex-direction: column; gap: 6px; }}
  .tool-call summary, .card-tool summary, .card-sys summary {{ cursor: pointer; font-size: 13px; list-style: none; }}
  table {{ width: 100%; border-collapse: collapse; background: var(--surface); border: 1px solid var(--border); border-radius: 12px; overflow: hidden; font-size: 12.5px; }}
  th, td {{ padding: 8px 10px; border-bottom: 1px solid var(--border); text-align: left; }}
  th {{ background: #faf9f7; color: var(--muted); font-weight: 600; }}
  .num {{ text-align: right; font-family: var(--mono); }}
  .muted {{ color: var(--muted); }}
  .wf-track {{ width: 180px; height: 8px; background: #f1efe9; border-radius: 99px; overflow: hidden; }}
  .wf-bar {{ height: 100%; border-radius: 99px; background: #2563eb; }}
  .bar-llm {{ background: var(--accent); }}
  .bar-subagent {{ background: #7c3aed; }}
  .bar-err {{ background: var(--err); }}
  .kind {{ font-family: var(--mono); font-size: 11px; padding: 1px 6px; border-radius: 4px; background: #f3f2ee; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>{title}</h1>
    <div class="meta">
      <span>Session: <code>{sid}</code></span>
      <span>Model: <code>{model}</code></span>
      <span>Sandbox: <code>{sandbox}</code></span>
      <span>Workspace: <code>{ws}</code></span>
    </div>
    <div class="kpis">
      <div class="kpi"><div class="k">Total Tokens</div><div class="v">{total_tokens:,}</div></div>
      <div class="kpi"><div class="k">KV-Cache Hit</div><div class="v">{cache_rate}</div></div>
      <div class="kpi"><div class="k">Est. Cost (USD)</div><div class="v">${cost_usd:.4f}</div></div>
      <div class="kpi"><div class="k">Trace Spans</div><div class="v">{len(traces)} ({total_ms}ms)</div></div>
      <div class="kpi"><div class="k">Checkpoints</div><div class="v">{cp_count}</div></div>
    </div>
  </header>

  <div class="tabs">
    <button class="tab active" onclick="showPane('timeline', this)">对话与工具轨迹 ({len(messages)})</button>
    <button class="tab" onclick="showPane('waterfall', this)">Trace 耗时瀑布图 ({len(traces)})</button>
  </div>

  <div id="pane-timeline" class="pane active">
    {"".join(timeline_blocks) if timeline_blocks else '<p class="muted">No messages recorded.</p>'}
  </div>
  <div id="pane-waterfall" class="pane">
    {waterfall_html}
  </div>
</div>
<script>
function showPane(id, btn) {{
  document.querySelectorAll('.pane').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
  document.getElementById('pane-' + id).classList.add('active');
  btn.classList.add('active');
}}
</script>
</body>
</html>
"""
