"""Generate offline acceptance reports and read-only failure summaries."""
from __future__ import annotations

from html import escape
from pathlib import Path
from xml.etree import ElementTree

from forge_agent.core.redaction import redact_text


def junit_summary(path: Path) -> dict:
    """Read a local JUnit report. No commands or test code are executed."""
    if path.stat().st_size > 10_000_000:
        raise ValueError("JUnit report exceeds 10 MB")
    xml = path.read_text(encoding="utf-8-sig")
    if "<!DOCTYPE" in xml or "<!ENTITY" in xml:
        raise ValueError("Expected plain JUnit XML")
    try:
        root = ElementTree.fromstring(xml)
    except ElementTree.ParseError as exc:
        raise ValueError(f"Invalid JUnit XML: {exc}") from exc
    cases = list(root.iter("testcase"))
    if not cases or root.tag not in {"testsuites", "testsuite"}:
        raise ValueError("No JUnit test cases found")
    failures = []
    skipped = 0
    for case in cases:
        issue = next((c for c in case if c.tag in ("failure", "error")), None)
        if issue is not None:
            test = "::".join(filter(None, (case.get("classname"), case.get("name"))))
            detail = issue.get("message") or (issue.text or "").strip()
            failures.append({"test": redact_text(test)[:240], "kind": issue.tag,
                             "detail": redact_text(detail)[:500]})
        elif case.find("skipped") is not None:
            skipped += 1
    return {"total": len(cases), "skipped": skipped, "passed": len(cases) - skipped - len(failures),
            "failures": failures}


def render_report(folder: Path, result: dict) -> str:
    esc = escape
    ok = result["passed"]
    revision = result["revision"]
    head = revision["head"][:12] or "未绑定 Git 提交"
    rows, shots = [], []
    labels = {"visible": "检查可见性", "text": "核对文本", "click": "点击"}
    states = {"passed": "通过", "failed": "失败", "skipped": "未运行"}
    for i, item in enumerate(result["steps"], 1):
        selector = esc(item["selector"])
        expected = esc(item.get("expected") or "")
        label = labels[item["action"]]
        status = item["status"]
        rows.append(f'<li><b>{i:02}</b><div>{label} <code>{selector}</code> {expected}</div>'
                    f'<strong class="{status}">{states[status]}</strong></li>')
        if image := item.get("image"):
            shots.append(f'<figure><a href="{image}"><img src="{image}" alt="步骤 {i}"></a>'
                         f'<figcaption>{i:02}　{label} · {selector}</figcaption></figure>')
    if (folder / "failure.png").is_file():
        shots.append('<figure><a href="failure.png"><img src="failure.png" alt="中断现场"></a>'
                     '<figcaption>中断现场</figcaption></figure>')
    comparison = ""
    if result.get("baseline") and shots:
        comparison = (f'<section><h2>对照上次运行</h2><div class="shots">'
                      f'<figure><a href="baseline.png"><img src="baseline.png" alt="基线"></a>'
                      f'<figcaption>上次 · {esc(result["baseline"])}</figcaption></figure>'
                      f'{shots[-1]}</div></section>')
    notes = result["errors"] + result["console"]
    if result["blocked_requests"]:
        notes.append(f'已阻止 {result["blocked_requests"]} 个非同源或写入请求')
    issues = "".join(f'<pre class="failed">{esc(x)}</pre>' for x in notes)
    gaps = "、".join(esc(g) for g in result["not_covered"]) or "仅验证上方列出的步骤"
    if not revision["files"]:
        gaps += "。未指定需要核对的源文件"
    paths = "".join(f'<li><code>{esc(name)}</code><small>{digest[:16] if digest else "已删除"}</small></li>'
                    for name, digest in revision["files"].items())
    diff = esc(revision["patch"]) or "没有可展示的 Git 差异"
    rerun = f"forge verify web .forge/evidence/{esc(folder.name)}/scenario.json --browser {esc(result['browser'])}"
    return f"""<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'self'">
<title>{esc(result['title'])} · ForgeAgent</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;background:#f5f6f4;color:#202c2a;font:15px/1.65 system-ui,sans-serif}}
main{{width:min(1100px,94%);margin:40px auto 70px}}header,section{{background:white;border:1px solid #dde3df;
border-radius:14px;margin:18px 0;padding:22px 26px}}header{{background:#173932;color:#effbf5}}
header span{{color:#ade0cc;font-size:13px;letter-spacing:1px}}header b{{float:right;color:{'#a1f3bd' if ok else '#ffbda8'}}}
h1{{font-size:clamp(20px,4vw,32px);margin:12px 0}}h2{{font-size:17px;margin:0 0 14px}}a{{color:#17654e}}
ul{{padding:0;margin:0}}li{{display:flex;gap:16px;align-items:baseline;padding:10px 0;border-top:1px solid #eee}}
li b,small,.skipped{{color:#768681}}strong,small{{margin-left:auto;white-space:nowrap}}.passed{{color:#11734b}}
.failed{{color:#a33721}}code,pre{{font:13px/1.6 ui-monospace,monospace;overflow-wrap:anywhere}}
pre{{background:#f4f6f5;padding:14px;white-space:pre-wrap;max-height:420px;overflow:auto}}
.shots{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(370px,100%),1fr));gap:18px}}
figure{{margin:0;min-width:0}}img{{width:100%;border:1px solid #ddd;border-radius:8px}}
figcaption,footer{{font-size:13px;color:#53665f;overflow-wrap:anywhere}}summary{{cursor:pointer;margin-top:10px}}
</style><main><header><b>{"通过" if ok else "未通过"}</b>
<span>FORGEAGENT　/　浏览器验收　·　v{esc(result["version"])}</span>
<h1>{esc(result["title"])}</h1>{esc(result["url"])}　·　{esc(result["browser"])} {esc(result.get("browser_version",""))}
　·　{result["duration_ms"]} ms　·　{esc(result["started"][:19])} UTC</header>
<section><h2>检查记录</h2><ul>{''.join(rows)}</ul>{issues}</section>
{comparison}<section><h2>页面截图</h2><div class="shots">{''.join(shots) or "未获得截图"}</div></section>
<section><h2>代码版本　<code>{head}</code></h2><ul>{paths}</ul>
<details><summary>查看相对 HEAD 的差异节选</summary><pre>{diff}</pre></details></section>
<section><h2>未覆盖范围</h2>{gaps}</section>
<section><h2>从项目根目录复跑</h2><pre>{esc(rerun)}</pre>
<a href="scenario.json">场景文件</a>　<a href="result.json">结构化结果</a></section>
<footer>仅包含指定路径和浏览器步骤。截图可能包含页面上的个人信息，请核对后再分享。</footer></main></html>"""
