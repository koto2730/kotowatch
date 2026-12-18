package report

import (
	"fmt"
	"io"
	"strings"
)

const textCellMax = 70

// RenderText writes a plain-text report suited to a terminal.
func RenderText(w io.Writer, v *View) error {
	var b strings.Builder
	line := strings.Repeat("=", 80)
	fmt.Fprintf(&b, "%s\n  %s\n%s\n", line, v.Title, line)
	fmt.Fprintf(&b, "  対象期間 : %s", v.Period)
	if v.Duration != "" {
		fmt.Fprintf(&b, "（%s）", v.Duration)
	}
	fmt.Fprintf(&b, "\n  作成日時 : %s\n\n", v.Generated)

	b.WriteString("■ 概要\n")
	for _, s := range v.Stats {
		fmt.Fprintf(&b, "  %s%s\n", padRight(s.Label, 14), s.Value)
	}
	b.WriteString("  重要度別    ")
	for i, s := range v.SevStats {
		if i > 0 {
			b.WriteString(" / ")
		}
		fmt.Fprintf(&b, "%s %s", s.Label, s.Value)
	}
	b.WriteString("\n\n■ 注目ポイント\n")
	for _, f := range v.Findings {
		fmt.Fprintf(&b, "  - %s\n", f)
	}
	b.WriteString("\n")

	if len(v.Timeline) > 1 {
		fmt.Fprintf(&b, "■ 時系列（%s単位, # = イベント, ! = アラートあり）\n", v.TimeUnit)
		for _, bk := range v.Timeline {
			bar := ""
			if v.TLMax > 0 {
				bar = strings.Repeat("#", (bk.Events*40+v.TLMax-1)/v.TLMax)
			}
			mark := " "
			if bk.Alerts > 0 {
				mark = "!"
			}
			fmt.Fprintf(&b, "  %s %s %7s %-40s", bk.Start.Format("01-02 15:04"), mark, num(bk.Events), bar)
			if bk.Alerts > 0 {
				fmt.Fprintf(&b, " alert:%s", num(bk.Alerts))
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}

	for _, sec := range v.Sections {
		fmt.Fprintf(&b, "■ %s\n", sec.Title)
		for _, t := range sec.Tables {
			fmt.Fprintf(&b, "\n  [%s]\n", t.Title)
			if t.Note != "" {
				fmt.Fprintf(&b, "  ※ %s\n", t.Note)
			}
			if len(t.Rows) == 0 {
				fmt.Fprintf(&b, "  (%s)\n", t.Empty)
				continue
			}
			writeTextTable(&b, t)
		}
		b.WriteString("\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func writeTextTable(b *strings.Builder, t Table) {
	widths := make([]int, len(t.Headers))
	cells := make([][]string, len(t.Rows))
	for i, h := range t.Headers {
		widths[i] = dispWidth(h)
	}
	for r, row := range t.Rows {
		cells[r] = make([]string, len(row))
		for i, c := range row {
			s := truncate(c.Text, textCellMax)
			cells[r][i] = s
			widths[i] = max(widths[i], dispWidth(s))
		}
	}
	writeRow := func(vals []string) {
		b.WriteString("  ")
		for i, s := range vals {
			if i == len(vals)-1 {
				b.WriteString(s)
			} else {
				b.WriteString(padRight(s, widths[i]+2))
			}
		}
		b.WriteString("\n")
	}
	writeRow(t.Headers)
	sep := make([]string, len(widths))
	for i, w := range widths {
		sep[i] = strings.Repeat("-", w)
	}
	writeRow(sep)
	for _, row := range cells {
		writeRow(row)
	}
}

// dispWidth approximates terminal column width (East Asian wide runes count as 2).
func dispWidth(s string) int {
	w := 0
	for _, r := range s {
		w += runeWidth(r)
	}
	return w
}

func runeWidth(r rune) int {
	switch {
	case r >= 0x1100 && r <= 0x115F, // Hangul Jamo
		r >= 0x2E80 && r <= 0xA4CF && r != 0x303F, // CJK radicals … Yi (incl. kana, ー, CJK punctuation)
		r >= 0xAC00 && r <= 0xD7A3,                // Hangul syllables
		r >= 0xF900 && r <= 0xFAFF,                // CJK compatibility ideographs
		r >= 0xFE30 && r <= 0xFE4F,                // CJK compatibility forms
		r >= 0xFF00 && r <= 0xFF60,                // fullwidth forms
		r >= 0xFFE0 && r <= 0xFFE6,
		r >= 0x20000 && r <= 0x3FFFD: // CJK extensions
		return 2
	}
	return 1
}

func padRight(s string, w int) string {
	if d := w - dispWidth(s); d > 0 {
		return s + strings.Repeat(" ", d)
	}
	return s
}

func truncate(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if dispWidth(s) <= max {
		return s
	}
	w := 0
	for i, r := range s {
		w += runeWidth(r)
		if w > max-1 {
			return s[:i] + "…"
		}
	}
	return s
}
