package main

import (
	"strings"
	"unicode"
)

// Node names from airport panels are full of emoji (flags, charts, clouds,
// crosses). The handheld font has no emoji glyphs, so those code points render
// as "?" -- strip them at import time. Flag pairs are converted to their
// two-letter region code so the location hint is not lost.
func cleanNodeName(s string) string {
	rs := []rune(s)
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		if isRegionalIndicator(r) {
			if i+1 < len(rs) && isRegionalIndicator(rs[i+1]) {
				b.WriteRune('A' + (r - 0x1F1E6))
				b.WriteRune('A' + (rs[i+1] - 0x1F1E6))
				i++
				if i+1 < len(rs) && !unicode.IsSpace(rs[i+1]) && !isNameSeparator(rs[i+1]) {
					b.WriteRune(' ')
				}
			}
			continue
		}
		if isEmojiRune(r) {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	for strings.Contains(out, "__") {
		out = strings.ReplaceAll(out, "__", "_")
	}
	out = strings.Trim(out, " _-|,·")
	if out == "" {
		// Pure-emoji name: keep something deterministic instead of an empty row.
		return "node"
	}
	return out
}

func isRegionalIndicator(r rune) bool {
	return r >= 0x1F1E6 && r <= 0x1F1FF
}

func isNameSeparator(r rune) bool {
	switch r {
	case '_', '-', '|', ',', '·', '.', ':', '/', '(', ')', '[', ']':
		return true
	}
	return false
}

func isEmojiRune(r rune) bool {
	switch {
	case r == 0x200D, r == 0x20E3: // ZWJ, combining keycap
		return true
	case r >= 0xFE00 && r <= 0xFE0F: // variation selectors
		return true
	case r >= 0xE0020 && r <= 0xE007F: // tag characters
		return true
	case r >= 0x1F000 && r <= 0x1FAFF: // pictographs, flags, skin tones, symbols
		return true
	case r >= 0x2600 && r <= 0x27BF: // misc symbols and dingbats (☁ ❌ ✨ ✅ ...)
		return true
	case r >= 0x2300 && r <= 0x23FF: // watch/hourglass/media control symbols
		return true
	case r >= 0x2B00 && r <= 0x2BFF: // stars, arrows with emoji presentation
		return true
	case r == 0x203C, r == 0x2049, r == 0x00A9, r == 0x00AE, r == 0x2122:
		return true
	}
	return false
}
