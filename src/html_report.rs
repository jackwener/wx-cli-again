//! Zero-dependency single-file interactive HTML renderers with strict HTML escaping
//! and SHA-256 CSP (`default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-...'`).
//!
//! Covers:
//! - Interactive Chat Export (`wx export -f html`)
//! - Flagship 4-Tab Intelligence & PKB Brief (`wx kb report` / `wx digest group --html`)
//! - Quantitative Analytics & 7×24 Heatmap Report (`wx report --html`)

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn script_sha256_csp(script_body: &str) -> String {
    let digest = Sha256::digest(script_body.as_bytes());
    let b64 = STANDARD.encode(digest);
    format!(
        "default-src 'none'; img-src data: file:; style-src 'unsafe-inline'; script-src 'sha256-{}'; base-uri 'none'; form-action 'none'",
        b64
    )
}

/// Render an interactive single-file HTML chat export with live search, sender filter,
/// message-type filter, light/dark theme switcher, and strict CSP.
pub fn render_chat_export_html(chat_name: &str, is_group: bool, messages: &[Value]) -> String {
    let mut senders: Vec<String> = messages
        .iter()
        .filter_map(|m| m["sender"].as_str().map(|s| s.to_string()))
        .filter(|s| !s.is_empty())
        .collect();
    senders.sort();
    senders.dedup();

    let mut sender_opts = String::from("<option value=\"\">全部发言人</option>");
    for s in &senders {
        sender_opts.push_str(&format!(
            "<option value=\"{}\">{}</option>",
            escape_html(s),
            escape_html(s)
        ));
    }

    let mut rows_html = String::new();
    for m in messages {
        let time = escape_html(m["time"].as_str().unwrap_or(""));
        let sender = escape_html(m["sender"].as_str().unwrap_or(""));
        let typ = escape_html(m["type"].as_str().unwrap_or("文本"));
        let content = escape_html(m["content"].as_str().unwrap_or("")).replace('\n', "<br>");
        let url_html = m["url"]
            .as_str()
            .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
            .map(|u| {
                format!(
                    "<div class=\"url\"><a href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\">{}</a></div>",
                    escape_html(u),
                    escape_html(u)
                )
            })
            .unwrap_or_default();

        rows_html.push_str(&format!(
            "<article class=\"msg\" data-sender=\"{}\" data-type=\"{}\">\
             <header><span class=\"sender\">{}</span><span class=\"badge\">{}</span><time>{}</time></header>\
             <div class=\"body\">{}</div>{}\
             </article>\n",
            sender,
            typ,
            if sender.is_empty() { "消息".to_string() } else { sender.clone() },
            typ,
            time,
            content,
            url_html
        ));
    }

    let script = r#"
(function(){
  const q = document.getElementById('q');
  const sf = document.getElementById('sf');
  const cnt = document.getElementById('cnt');
  const cards = Array.from(document.querySelectorAll('.msg'));
  const apply = () => {
    const kw = (q.value || '').trim().toLowerCase();
    const who = sf.value || '';
    let shown = 0;
    for (const el of cards) {
      const okWho = !who || el.dataset.sender === who;
      const okKw = !kw || el.textContent.toLowerCase().includes(kw);
      const vis = okWho && okKw;
      el.style.display = vis ? '' : 'none';
      if (vis) shown++;
    }
    cnt.textContent = shown + ' / ' + cards.length + ' 条';
  };
  q.addEventListener('input', apply);
  sf.addEventListener('change', apply);
  document.getElementById('theme').addEventListener('click', () => {
    document.documentElement.classList.toggle('dark');
  });
  window.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault(); q.focus(); q.select();
    }
  });
  apply();
})();
"#;
    let csp = script_sha256_csp(script);
    let badge = if is_group { "群聊" } else { "私聊" };

    format!(
        r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<title>{title} · 微信聊天导出</title>
<style>
:root {{ --bg:#f7f8fa; --card:#ffffff; --fg:#18181b; --muted:#6b7280; --border:#e5e7eb; --accent:#07c160; }}
:root.dark {{ --bg:#111317; --card:#1b1f26; --fg:#f3f4f6; --muted:#9ca3af; --border:#2d333f; --accent:#22c55e; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--fg); }}
.topbar {{ position:sticky; top:0; z-index:10; background:var(--card); border-bottom:1px solid var(--border); padding:12px 20px; display:flex; gap:10px; flex-wrap:wrap; align-items:center; }}
.topbar h1 {{ margin:0; font-size:16px; margin-right:auto; }}
.topbar input, .topbar select, .topbar button {{ padding:6px 10px; border:1px solid var(--border); border-radius:6px; background:var(--bg); color:var(--fg); font-size:13px; }}
.topbar button {{ cursor:pointer; }}
.wrap {{ max-width:920px; margin:20px auto; padding:0 16px 40px; }}
.msg {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:12px 14px; margin-bottom:10px; }}
.msg header {{ display:flex; align-items:center; gap:8px; margin-bottom:6px; font-size:12px; color:var(--muted); }}
.sender {{ font-weight:600; color:var(--fg); }}
.badge {{ background:var(--bg); border:1px solid var(--border); border-radius:4px; padding:0 6px; font-size:11px; }}
.msg time {{ margin-left:auto; }}
.body {{ word-break:break-word; }}
.url {{ margin-top:6px; font-size:12px; word-break:break-all; }}
.url a {{ color:var(--accent); text-decoration:none; }}
@media print {{ .topbar {{ display:none; }} body {{ background:#fff; color:#000; }} }}
</style>
</head>
<body>
<div class="topbar">
  <h1>{title} <span class="badge">{badge}</span></h1>
  <input id="q" type="search" placeholder="搜索消息 (⌘K / Ctrl+K)…">
  <select id="sf">{sender_opts}</select>
  <span id="cnt" style="font-size:12px;color:var(--muted)"></span>
  <button id="theme" type="button">深/浅色</button>
</div>
<main class="wrap">{rows_html}</main>
<script>{script}</script>
</body>
</html>"#,
        csp = csp,
        title = escape_html(chat_name),
        badge = badge,
        sender_opts = sender_opts,
        rows_html = rows_html,
        script = script,
    )
}

/// Render flagship 4-tab interactive Intelligence & PKB Brief HTML
/// (Overview / Group Digest / Contacts & Promises / Articles & Link Radar) with ⌘K instant search and strict CSP.
pub fn render_intelligence_brief_html(
    title: &str,
    group_digest: &Value,
    contacts_digest: &Value,
    articles: &[Value],
) -> String {
    let cov = &group_digest["coverage"];
    let groups_n = cov["groups_analyzed"].as_u64().unwrap_or(0);
    let msgs_n = cov["total_messages_read"].as_u64().unwrap_or(0);
    let promises_n = contacts_digest["open_promise_count"].as_u64().unwrap_or(0);
    let links_n = group_digest["link_radar"]["total_unique_links"]
        .as_u64()
        .unwrap_or(0);

    // Tab 2: Group cards
    let mut group_cards = String::new();
    if let Some(groups) = group_digest["groups"].as_array() {
        for g in groups.iter().take(30) {
            let gname = escape_html(g["chat"].as_str().unwrap_or(""));
            let promoted = if g["promoted_project_group"].as_bool().unwrap_or(false) {
                "<span class=\"pill warn\">交付/项目群</span>"
            } else {
                ""
            };
            let mut t_html = String::new();
            if let Some(threads) = g["threads"].as_array() {
                for t in threads.iter().take(6) {
                    let att = t["attention"].as_str().unwrap_or("背景动态");
                    let pill_cls = match att {
                        "立即处理" => "pill danger",
                        "值得关注" => "pill warn",
                        _ => "pill",
                    };
                    let mut q_html = String::new();
                    if let Some(qs) = t["evidence_quotes"].as_array() {
                        for q in qs {
                            q_html.push_str(&format!(
                                "<blockquote><span class=\"muted\">{}</span> <b>{}</b>: {}</blockquote>",
                                escape_html(q["time"].as_str().unwrap_or("")),
                                escape_html(q["sender"].as_str().unwrap_or("")),
                                escape_html(q["content"].as_str().unwrap_or("")),
                            ));
                        }
                    }
                    t_html.push_str(&format!(
                        "<div class=\"thread searchable\"><div class=\"th-head\"><span class=\"{}\">{}</span> <b>{}</b> <span class=\"muted\">{} ~ {} ({}条/{}人)</span></div>{}</div>",
                        pill_cls,
                        escape_html(att),
                        escape_html(t["topic"].as_str().unwrap_or("")),
                        escape_html(t["start_time"].as_str().unwrap_or("")),
                        escape_html(t["end_time"].as_str().unwrap_or("")),
                        t["message_count"].as_u64().unwrap_or(0),
                        t["speaker_count"].as_u64().unwrap_or(0),
                        q_html,
                    ));
                }
            }
            group_cards.push_str(&format!(
                "<details class=\"card searchable\" open><summary><b>{}</b> {} <span class=\"muted\">{} 条实质消息 · {} 位发言人</span></summary><div class=\"card-body\">{}</div></details>",
                gname,
                promoted,
                g["substantive_messages"].as_u64().unwrap_or(0),
                g["speakers"].as_u64().unwrap_or(0),
                t_html,
            ));
        }
    }

    // Tab 3: Contacts & Promises
    let mut promise_rows = String::new();
    if let Some(ps) = contacts_digest["open_promises"].as_array() {
        for p in ps {
            promise_rows.push_str(&format!(
                "<tr class=\"searchable\"><td><b>{}</b></td><td><span class=\"pill danger\">{}</span></td><td>{}</td><td>{}</td></tr>",
                escape_html(p["chat"].as_str().unwrap_or("")),
                escape_html(p["state"].as_str().unwrap_or("open")),
                escape_html(p["time"].as_str().unwrap_or("")),
                escape_html(p["quote"].as_str().unwrap_or("")),
            ));
        }
    }
    let mut queue_rows = String::new();
    if let Some(qs) = contacts_digest["queue"].as_array() {
        for q in qs.iter().take(40) {
            queue_rows.push_str(&format!(
                "<tr class=\"searchable\"><td><b>{}</b></td><td><span class=\"pill\">{}</span></td><td>{}h</td><td>{}</td></tr>",
                escape_html(q["chat"].as_str().unwrap_or("")),
                escape_html(q["state"].as_str().unwrap_or("")),
                q["waiting_hours"].as_f64().unwrap_or(0.0),
                escape_html(q["last_content"].as_str().unwrap_or("")),
            ));
        }
    }

    // Tab 4: Articles & Link Radar
    let mut article_rows = String::new();
    for a in articles.iter().take(60) {
        let url = a["url"].as_str().unwrap_or("");
        let link = if url.starts_with("http://") || url.starts_with("https://") {
            format!(
                "<a href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\">{}</a>",
                escape_html(url),
                escape_html(a["title"].as_str().unwrap_or(""))
            )
        } else {
            escape_html(a["title"].as_str().unwrap_or(""))
        };
        article_rows.push_str(&format!(
            "<tr class=\"searchable\"><td>{}</td><td>{}</td><td>{}</td></tr>",
            escape_html(a["account"].as_str().unwrap_or("")),
            link,
            escape_html(a["time"].as_str().unwrap_or("")),
        ));
    }
    let mut link_rows = String::new();
    if let Some(ls) = group_digest["link_radar"]["links"].as_array() {
        for l in ls.iter().take(40) {
            let u = l["canonical_url"].as_str().unwrap_or("");
            link_rows.push_str(&format!(
                "<tr class=\"searchable\"><td><span class=\"pill\">{}</span></td><td>{}</td><td>{}</td><td><a href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\">{}</a></td></tr>",
                escape_html(l["signal_tier"].as_str().unwrap_or("")),
                l["group_count"].as_u64().unwrap_or(0),
                l["mentions"].as_u64().unwrap_or(0),
                escape_html(u),
                escape_html(u),
            ));
        }
    }

    let script = r#"
(function(){
  const tabs = Array.from(document.querySelectorAll('.tab-btn'));
  const panels = Array.from(document.querySelectorAll('.panel'));
  const activate = (id) => {
    tabs.forEach(b => b.classList.toggle('active', b.dataset.tab === id));
    panels.forEach(p => p.classList.toggle('active', p.id === id));
  };
  tabs.forEach(b => b.addEventListener('click', () => activate(b.dataset.tab)));
  const q = document.getElementById('q');
  const items = Array.from(document.querySelectorAll('.searchable'));
  q.addEventListener('input', () => {
    const kw = (q.value || '').trim().toLowerCase();
    for (const el of items) {
      const hit = !kw || el.textContent.toLowerCase().includes(kw);
      el.style.display = hit ? '' : 'none';
      if (hit && kw && el.tagName === 'DETAILS') el.open = true;
    }
  });
  document.getElementById('theme').addEventListener('click', () => {
    document.documentElement.classList.toggle('dark');
  });
  window.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault(); q.focus(); q.select();
    }
  });
})();
"#;
    let csp = script_sha256_csp(script);

    format!(
        r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<title>{title}</title>
<style>
:root {{ --bg:#f6f7fb; --card:#ffffff; --fg:#111827; --muted:#6b7280; --border:#e5e7eb; --accent:#07c160; --danger:#dc2626; --warn:#d97706; }}
:root.dark {{ --bg:#0f1217; --card:#181c24; --fg:#f3f4f6; --muted:#9ca3af; --border:#2a303c; --accent:#22c55e; --danger:#f87171; --warn:#fbbf24; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--fg); }}
.nav {{ position:sticky; top:0; z-index:20; background:var(--card); border-bottom:1px solid var(--border); padding:12px 20px; display:flex; gap:10px; align-items:center; flex-wrap:wrap; }}
.nav h1 {{ margin:0; font-size:16px; margin-right:12px; }}
.tab-btn {{ border:1px solid var(--border); background:transparent; color:var(--fg); padding:6px 12px; border-radius:6px; cursor:pointer; font-size:13px; }}
.tab-btn.active {{ background:var(--accent); color:#fff; border-color:var(--accent); }}
.nav input {{ margin-left:auto; padding:6px 10px; border:1px solid var(--border); border-radius:6px; background:var(--bg); color:var(--fg); min-width:220px; }}
.wrap {{ max-width:1100px; margin:20px auto; padding:0 18px 48px; }}
.panel {{ display:none; }}
.panel.active {{ display:block; }}
.kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:12px; margin-bottom:20px; }}
.kpi {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; }}
.kpi .val {{ font-size:26px; font-weight:700; color:var(--accent); }}
.kpi .lbl {{ font-size:12px; color:var(--muted); }}
.card {{ background:var(--card); border:1px solid var(--border); border-radius:10px; margin-bottom:12px; padding:12px 16px; }}
.card summary {{ cursor:pointer; list-style:none; display:flex; gap:8px; align-items:center; flex-wrap:wrap; }}
.card-body {{ margin-top:10px; }}
.thread {{ border-top:1px dashed var(--border); padding:10px 0; }}
.thread:first-child {{ border-top:none; }}
blockquote {{ margin:6px 0 0 8px; padding:6px 10px; border-left:3px solid var(--accent); background:var(--bg); border-radius:4px; font-size:13px; }}
.pill {{ display:inline-block; padding:1px 7px; border-radius:999px; font-size:11px; border:1px solid var(--border); background:var(--bg); }}
.pill.danger {{ border-color:var(--danger); color:var(--danger); }}
.pill.warn {{ border-color:var(--warn); color:var(--warn); }}
.muted {{ color:var(--muted); font-size:12px; }}
table {{ width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--border); border-radius:10px; overflow:hidden; margin-bottom:18px; }}
th, td {{ text-align:left; padding:9px 12px; border-bottom:1px solid var(--border); font-size:13px; vertical-align:top; }}
th {{ background:var(--bg); font-weight:600; }}
a {{ color:var(--accent); text-decoration:none; word-break:break-all; }}
@media print {{ .nav {{ display:none; }} .panel {{ display:block !important; }} }}
</style>
</head>
<body>
<header class="nav">
  <h1>{title}</h1>
  <button class="tab-btn active" data-tab="p-overview" type="button">总览</button>
  <button class="tab-btn" data-tab="p-groups" type="button">群聊情报</button>
  <button class="tab-btn" data-tab="p-contacts" type="button">联系人与承诺</button>
  <button class="tab-btn" data-tab="p-articles" type="button">公众号与链接</button>
  <input id="q" type="search" placeholder="全局检索 (⌘K)…">
  <button id="theme" class="tab-btn" type="button">深/浅色</button>
</header>
<main class="wrap">
  <section id="p-overview" class="panel active">
    <div class="kpis">
      <div class="kpi"><div class="val">{groups_n}</div><div class="lbl">覆盖群聊</div></div>
      <div class="kpi"><div class="val">{msgs_n}</div><div class="lbl">分析消息条数</div></div>
      <div class="kpi"><div class="val">{promises_n}</div><div class="lbl">未兑现承诺</div></div>
      <div class="kpi"><div class="val">{links_n}</div><div class="lbl">去重链接雷达</div></div>
      <div class="kpi"><div class="val">{articles_n}</div><div class="lbl">公众号文章</div></div>
    </div>
    <h2>待兑现承诺速览</h2>
    <table><thead><tr><th>联系人</th><th>状态</th><th>时间</th><th>承诺原话</th></tr></thead><tbody>{promise_rows}</tbody></table>
  </section>
  <section id="p-groups" class="panel">{group_cards}</section>
  <section id="p-contacts" class="panel">
    <h2>联系人跟进队列</h2>
    <table><thead><tr><th>联系人</th><th>状态</th><th>等待</th><th>最新消息</th></tr></thead><tbody>{queue_rows}</tbody></table>
  </section>
  <section id="p-articles" class="panel">
    <h2>跨群链接雷达</h2>
    <table><thead><tr><th>分级</th><th>群数</th><th>次数</th><th>规范链接</th></tr></thead><tbody>{link_rows}</tbody></table>
    <h2>公众号文章</h2>
    <table><thead><tr><th>公众号</th><th>标题</th><th>时间</th></tr></thead><tbody>{article_rows}</tbody></table>
  </section>
</main>
<script>{script}</script>
</body>
</html>"#,
        csp = csp,
        title = escape_html(title),
        groups_n = groups_n,
        msgs_n = msgs_n,
        promises_n = promises_n,
        links_n = links_n,
        articles_n = articles.len(),
        promise_rows = promise_rows,
        group_cards = group_cards,
        queue_rows = queue_rows,
        link_rows = link_rows,
        article_rows = article_rows,
        script = script,
    )
}

/// Render quantitative `wx report` into a self-contained HTML page with 7×24 heatmap & reply-time bars.
pub fn render_report_html(report: &Value) -> String {
    let mut max_cell = 1u64;
    let mut rows = [[0u64; 24]; 7];
    if let Some(mat) = report["heatmap_7x24"].as_array() {
        for (d, row) in mat.iter().take(7).enumerate() {
            if let Some(cols) = row.as_array() {
                for (h, v) in cols.iter().take(24).enumerate() {
                    let n = v.as_u64().unwrap_or(0);
                    rows[d][h] = n;
                    max_cell = max_cell.max(n);
                }
            }
        }
    }

    const DAYS: [&str; 7] = ["周一", "周二", "周三", "周四", "周五", "周六", "周日"];
    let mut hm_html = String::from("<table class=\"hm\"><thead><tr><th></th>");
    for h in 0..24 {
        hm_html.push_str(&format!("<th>{:02}</th>", h));
    }
    hm_html.push_str("</tr></thead><tbody>");
    for (d, label) in DAYS.iter().enumerate() {
        hm_html.push_str(&format!("<tr><th>{}</th>", label));
        for h in 0..24 {
            let n = rows[d][h];
            let alpha = if n == 0 {
                0.05
            } else {
                0.15 + 0.85 * (n as f64 / max_cell as f64)
            };
            hm_html.push_str(&format!(
                "<td title=\"{} {:02}:00 · {} 条\" style=\"background:rgba(7,193,96,{:.2})\">{}</td>",
                label,
                h,
                n,
                alpha,
                if n > 0 { n.to_string() } else { String::new() }
            ));
        }
        hm_html.push_str("</tr>");
    }
    hm_html.push_str("</tbody></table>");

    let mut top_rows = String::new();
    if let Some(top) = report["top_chats"].as_array() {
        for c in top {
            top_rows.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape_html(c["chat"].as_str().unwrap_or("")),
                c["total"].as_u64().unwrap_or(0),
                c["self_msgs"].as_u64().unwrap_or(0),
                c["other_msgs"].as_u64().unwrap_or(0),
            ));
        }
    }

    let csp = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'";
    format!(
        r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<title>微信互动定量报告</title>
<style>
body {{ font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; max-width:1040px; margin:24px auto; padding:0 16px; color:#111827; background:#f8fafc; }}
.kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:24px; }}
.kpi {{ background:#fff; border:1px solid #e5e7eb; border-radius:10px; padding:14px; }}
.kpi b {{ font-size:24px; color:#07c160; display:block; }}
table {{ width:100%; border-collapse:collapse; background:#fff; border:1px solid #e5e7eb; margin-bottom:24px; }}
th, td {{ border:1px solid #e5e7eb; padding:6px 8px; text-align:center; font-size:12px; }}
.hm td {{ width:32px; height:28px; color:#064e3b; }}
</style>
</head>
<body>
<h1>微信互动定量报告</h1>
<div class="kpis">
  <div class="kpi"><b>{tot}</b>总消息数</div>
  <div class="kpi"><b>{days}</b>活跃天数</div>
  <div class="kpi"><b>{streak} 天</b>最长连续活跃</div>
  <div class="kpi"><b>{night}%</b>深夜消息占比 (00-05时)</div>
  <div class="kpi"><b>{med}</b>回复中位耗时</div>
</div>
<h2>7×24 活跃热力图</h2>
{hm_html}
<h2>Top 活跃会话</h2>
<table><thead><tr><th>会话</th><th>总计</th><th>我发出</th><th>对方/群友</th></tr></thead><tbody>{top_rows}</tbody></table>
</body>
</html>"#,
        csp = csp,
        tot = report["total_messages"].as_u64().unwrap_or(0),
        days = report["active_days"].as_u64().unwrap_or(0),
        streak = report["longest_streak_days"].as_u64().unwrap_or(0),
        night = report["night_owl_pct"].as_f64().unwrap_or(0.0),
        med = report["reply_time"]["median_sec"]
            .as_i64()
            .map(|s| format!("{}s", s))
            .unwrap_or_else(|| "-".into()),
        hm_html = hm_html,
        top_rows = top_rows,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn html_escaping_and_csp_hash_are_enforced() {
        let html = render_chat_export_html(
            "<script>alert(1)</script>",
            true,
            &[json!({"time":"2026-12-20 10:00","sender":"<b>Bob</b>","type":"文本","content":"x < y & \"z\""})],
        );
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("default-src 'none'"));
        assert!(html.contains("script-src 'sha256-"));
    }

    #[test]
    fn brief_and_report_html_render_cleanly() {
        let brief = render_intelligence_brief_html(
            "周报",
            &json!({"coverage":{"groups_analyzed":2,"total_messages_read":50},"groups":[],"link_radar":{"total_unique_links":1,"links":[]}}),
            &json!({"open_promise_count":0,"open_promises":[],"queue":[]}),
            &[],
        );
        assert!(brief.contains("Content-Security-Policy"));
        assert!(brief.contains("p-groups"));

        let rep = render_report_html(&json!({"total_messages":10,"active_days":3,"longest_streak_days":2,"night_owl_pct":5.0,"reply_time":{"median_sec":30},"heatmap_7x24":[],"top_chats":[]}));
        assert!(rep.contains("7×24 活跃热力图"));
    }
}
