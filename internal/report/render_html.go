package report

import (
	"html/template"
	"io"
	"strings"
)

var htmlTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"lower": strings.ToLower,
	"pct": func(n, max int) int {
		if max <= 0 {
			return 0
		}
		p := n * 100 / max
		if n > 0 && p < 1 {
			p = 1
		}
		return p
	},
	"num":  num,
	"last": func(b []Bucket) Bucket { return b[len(b)-1] },
	"tl":   func(b Bucket) string { return b.Start.Format("01-02 15:04") },
	"tlLong": func(b Bucket) string {
		return b.Start.Format(timeFmt[:16])
	},
}).Parse(htmlSrc))

// RenderHTML writes a self-contained HTML report.
func RenderHTML(w io.Writer, v *View) error { return htmlTmpl.Execute(w, v) }

const htmlSrc = `<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title>
<style>
:root{
  --bg:#f6f6f4;--surface:#ffffff;--ink:#0b0b0b;--ink2:#555;--ink3:#777;
  --line:#e7e7e7;--axis:#c2c2c2;--ring:rgba(11,11,11,.10);
  --bar:#2370cd;--bar-soft:#cce3fd;--alert:#dc3c3d;
  --critical:#dc3c3d;--serious:#f18a59;--warning:#fbb315;--low:#8a8a8a;
  --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;
}
@media (prefers-color-scheme: dark){
  :root{--bg:#111;--surface:#191919;--ink:#f2f2f2;--ink2:#b5b5b5;--ink3:#8c8c8c;
  --line:#303030;--axis:#474747;--ring:rgba(255,255,255,.10);
  --bar:#519ced;--bar-soft:#0e3d7e;--low:#6b6b6b}
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);
  font:14px/1.6 system-ui,-apple-system,"Segoe UI","Hiragino Sans","Noto Sans JP","Yu Gothic UI",Meiryo,sans-serif}
header{background:var(--surface);border-bottom:1px solid var(--ring);padding:24px 32px}
header h1{margin:0 0 4px;font-size:22px;letter-spacing:.01em}
header .meta{color:var(--ink2);font-size:13px}
nav{position:sticky;top:0;z-index:5;background:var(--surface);border-bottom:1px solid var(--ring);padding:8px 32px;display:flex;gap:18px;flex-wrap:wrap}
nav a{color:var(--ink2);text-decoration:none;font-size:13px}
nav a:hover{color:var(--ink)}
main{max-width:1280px;margin:0 auto;padding:24px 32px 64px}
.card{background:var(--surface);border:1px solid var(--ring);border-radius:12px;padding:20px 22px;margin-bottom:20px}
h2{font-size:18px;margin:36px 0 12px}
h3{font-size:15px;margin:0 0 10px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px;margin-bottom:12px}
.stat{background:var(--surface);border:1px solid var(--ring);border-radius:12px;padding:14px 16px}
.stat .label{color:var(--ink2);font-size:12px}
.stat .value{font-size:26px;font-weight:650;font-variant-numeric:tabular-nums;line-height:1.3}
.stat.sev{border-left:4px solid var(--sev)}
.findings{margin:0;padding-left:20px}
.findings li{margin:4px 0}
.sev-critical{--sev:var(--critical)}.sev-high{--sev:var(--serious)}.sev-medium{--sev:var(--warning)}.sev-low{--sev:var(--low)}
.badge{display:inline-flex;align-items:center;gap:6px;font-size:12px;font-weight:600;white-space:nowrap}
.badge::before{content:"";width:10px;height:10px;border-radius:3px;background:var(--sev)}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;color:var(--ink2);font-weight:600;border-bottom:1px solid var(--axis);padding:6px 10px;white-space:nowrap}
td{border-bottom:1px solid var(--line);padding:6px 10px;vertical-align:top}
tr:hover td{background:color-mix(in srgb,var(--bar) 6%,transparent)}
td.mono{font-family:var(--mono);font-size:12px;overflow-wrap:anywhere}
td.nw{white-space:nowrap;overflow-wrap:normal}
td.n{white-space:nowrap;font-variant-numeric:tabular-nums}
.barcell{display:flex;align-items:center;gap:8px;min-width:150px}
.barcell .track{flex:1;height:8px}
.barcell .fill{height:8px;background:var(--bar);border-radius:0 4px 4px 0;min-width:2px}
.barcell span{min-width:48px;text-align:right;font-variant-numeric:tabular-nums}
.note{color:var(--ink2);font-size:12px;margin:-4px 0 10px}
.empty{color:var(--ink3);font-style:italic;margin:0}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(480px,1fr));gap:20px}
.grid2 .card{margin-bottom:0}
.scroll{overflow-x:auto}
/* timeline */
.tl-title{display:flex;justify-content:space-between;align-items:baseline;gap:12px}
.legend{display:flex;gap:16px;color:var(--ink2);font-size:12px}
.legend i{display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:6px;vertical-align:-1px}
.tl-label{color:var(--ink2);font-size:12px;margin:12px 0 4px}
.tl{display:flex;align-items:flex-end;gap:2px;border-bottom:1px solid var(--axis);position:relative}
.tl.events{height:140px}.tl.alerts{height:56px}
.tl .col{flex:1;height:100%;display:flex;align-items:flex-end;position:relative;min-width:2px}
.tl .col i{display:block;width:100%;border-radius:4px 4px 0 0;background:var(--bar)}
.tl.alerts .col i{background:var(--alert)}
.tl .col:hover i{filter:brightness(1.15)}
.tl .col:hover{background:color-mix(in srgb,var(--ink) 5%,transparent)}
.tl .tip{display:none;position:absolute;bottom:calc(100% + 6px);left:50%;transform:translateX(-50%);background:var(--ink);color:var(--surface);
  font-size:12px;padding:6px 9px;border-radius:6px;white-space:nowrap;z-index:3;pointer-events:none}
.tl .col:hover .tip{display:block}
.axis{display:flex;justify-content:space-between;color:var(--ink3);font-size:11px;margin-top:4px;font-variant-numeric:tabular-nums}
details{margin-top:12px}
summary{cursor:pointer;color:var(--ink2);font-size:13px}
@media print{nav{display:none}.card{break-inside:avoid}body{background:#fff}}
</style>
</head>
<body>
<header>
  <h1>{{.Title}}</h1>
  <div class="meta">対象期間: {{.Period}}{{if .Duration}}（{{.Duration}}）{{end}} ・ 作成: {{.Generated}}</div>
</header>
<nav>
  <a href="#summary">概要</a>{{if gt (len .Timeline) 1}}<a href="#timeline">時系列</a>{{end}}{{range .Sections}}<a href="#{{.ID}}">{{.Title}}</a>{{end}}
</nav>
<main>
<section id="summary">
  <h2>概要</h2>
  <div class="stats">{{range .Stats}}<div class="stat"><div class="label">{{.Label}}</div><div class="value">{{.Value}}</div></div>{{end}}</div>
  <div class="stats">{{range .SevStats}}<div class="stat sev sev-{{lower .Severity}}"><div class="label"><span class="badge">{{.Label}}</span></div><div class="value">{{.Value}}</div></div>{{end}}</div>
  <div class="card"><h3>注目ポイント</h3><ul class="findings">{{range .Findings}}<li>{{.}}</li>{{end}}</ul></div>
</section>

{{if gt (len .Timeline) 1}}
<section id="timeline">
  <h2>時系列</h2>
  <div class="card">
    <div class="tl-title"><h3>{{.TimeUnit}}ごとの件数</h3>
      <div class="legend"><span><i style="background:var(--bar)"></i>イベント</span><span><i style="background:var(--alert)"></i>アラート</span></div></div>
    {{$tl := .Timeline}}{{$emax := 0}}{{$amax := 0}}
    {{range $tl}}{{if gt .Events $emax}}{{$emax = .Events}}{{end}}{{if gt .Alerts $amax}}{{$amax = .Alerts}}{{end}}{{end}}
    <div class="tl-label">イベント（最大 {{num $emax}}）</div>
    <div class="tl events">{{range $tl}}<div class="col"><i style="height:{{pct .Events $emax}}%"></i><div class="tip">{{tlLong .}}<br>イベント {{num .Events}} ・ アラート {{num .Alerts}}</div></div>{{end}}</div>
    <div class="tl-label">アラート（最大 {{num $amax}}）</div>
    <div class="tl alerts">{{range $tl}}<div class="col"><i style="height:{{pct .Alerts $amax}}%"></i><div class="tip">{{tlLong .}}<br>イベント {{num .Events}} ・ アラート {{num .Alerts}}</div></div>{{end}}</div>
    <div class="axis"><span>{{tl (index $tl 0)}}</span><span>{{tl (last $tl)}}</span></div>
    <details><summary>表で見る</summary><div class="scroll"><table><tr><th>時刻</th><th>イベント</th><th>アラート</th></tr>
    {{range $tl}}<tr><td class="n">{{tlLong .}}</td><td class="n">{{num .Events}}</td><td class="n">{{num .Alerts}}</td></tr>{{end}}</table></div></details>
  </div>
</section>
{{end}}

{{range .Sections}}
<section id="{{.ID}}">
  <h2>{{.Title}}</h2>
  {{if eq .ID "alerts"}}{{range .Tables}}{{template "table" .}}{{end}}
  {{else}}<div class="grid2">{{range .Tables}}{{template "table" .}}{{end}}</div>{{end}}
</section>
{{end}}
</main>
</body>
</html>
{{define "table"}}<div class="card">
  <h3>{{.Title}}</h3>
  {{if .Note}}<p class="note">{{.Note}}</p>{{end}}
  {{if not .Rows}}<p class="empty">{{.Empty}}</p>{{else}}
  {{$max := .BarMax}}
  <div class="scroll"><table>
    <tr>{{range .Headers}}<th>{{.}}</th>{{end}}</tr>
    {{range .Rows}}<tr>{{range .}}{{if .Severity}}<td><span class="badge sev-{{lower .Text}}">{{.Text}}</span></td>{{else if and .Bar $max}}<td><div class="barcell"><span>{{.Text}}</span><div class="track"><div class="fill" style="width:{{pct .Bar $max}}%"></div></div></div></td>{{else}}<td class="{{if .Mono}}mono{{end}}{{if .NoWrap}} nw{{end}}">{{.Text}}</td>{{end}}{{end}}</tr>
    {{end}}
  </table></div>{{end}}
</div>{{end}}`
