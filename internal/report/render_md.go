package report

import (
	"fmt"
	"io"
	"strings"
)

// RenderMarkdown writes the report as GitHub-flavored Markdown.
func RenderMarkdown(w io.Writer, v *View) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", v.Title)
	fmt.Fprintf(&b, "- 対象期間: %s", v.Period)
	if v.Duration != "" {
		fmt.Fprintf(&b, "（%s）", v.Duration)
	}
	fmt.Fprintf(&b, "\n- 作成日時: %s\n\n", v.Generated)

	b.WriteString("## 概要\n\n| 項目 | 件数 |\n| :--- | ---: |\n")
	for _, s := range v.Stats {
		fmt.Fprintf(&b, "| %s | %s |\n", s.Label, s.Value)
	}
	for _, s := range v.SevStats {
		fmt.Fprintf(&b, "| アラート %s | %s |\n", s.Label, s.Value)
	}
	b.WriteString("\n### 注目ポイント\n\n")
	for _, f := range v.Findings {
		fmt.Fprintf(&b, "- %s\n", mdEscape(f))
	}
	b.WriteString("\n")

	if len(v.Timeline) > 1 {
		fmt.Fprintf(&b, "## 時系列（%s単位）\n\n| 時刻 | イベント | アラート |\n| :--- | ---: | ---: |\n", v.TimeUnit)
		for _, bk := range v.Timeline {
			fmt.Fprintf(&b, "| %s | %s | %s |\n", bk.Start.Format(timeFmt[:16]), num(bk.Events), num(bk.Alerts))
		}
		b.WriteString("\n")
	}

	for _, sec := range v.Sections {
		fmt.Fprintf(&b, "## %s\n\n", sec.Title)
		for _, t := range sec.Tables {
			fmt.Fprintf(&b, "### %s\n\n", t.Title)
			if t.Note != "" {
				fmt.Fprintf(&b, "> %s\n\n", mdEscape(t.Note))
			}
			if len(t.Rows) == 0 {
				fmt.Fprintf(&b, "_%s_\n\n", t.Empty)
				continue
			}
			b.WriteString("| " + strings.Join(t.Headers, " | ") + " |\n|")
			for range t.Headers {
				b.WriteString(" --- |")
			}
			b.WriteString("\n")
			for _, row := range t.Rows {
				b.WriteString("|")
				for _, c := range row {
					raw := strings.Join(strings.Fields(c.Text), " ")
					s := mdEscape(raw)
					switch {
					case c.Severity:
						s = "**" + s + "**"
					case c.Mono && raw != "":
						// Code spans show < and > literally; only the table pipe needs escaping.
						s = "`" + strings.NewReplacer("`", "'", "|", `\|`).Replace(raw) + "`"
					}
					b.WriteString(" " + s + " |")
				}
				b.WriteString("\n")
			}
			b.WriteString("\n")
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func mdEscape(s string) string {
	return strings.NewReplacer("|", `\|`, "<", "&lt;", ">", "&gt;").Replace(s)
}
