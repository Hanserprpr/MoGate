package semantic

import (
	"strings"
	"testing"
)

func TestUnicodeWords(t *testing.T) {
	for _, s := range []string{"नई किताबें", "নতুন গল্প", "กําลังอ่าน", "عَرَبِيّ", "தமிழ் மொழி", "Cafe\u0301", "图书馆", "ひらがな", "메뉴 검색", "සිංහල"} {
		if !unicodeWords(s) {
			t.Errorf("rejected %q", s)
		}
	}
	for _, s := range []string{"", "books", "หนังสือ\x00", "संगीत\xff", "\u0301a", "ab \u0301", "a\u034f", "名\ufe0f",
		"किताबें\u200d", "စာ\u202e", "لُغة＇", "क्ष %27", "لغة 1", "क्ष --", "क्ष +", "क्ष ／", "あ or",
		"书 sélèct", "名前 se\u0301lect", "x\u0301 uNioN", "言葉 ｏｒ", "नाम 𝐒𝐄𝐋𝐄𝐂𝐓", strings.Repeat("क्ष", 256)} {
		if unicodeWords(s) {
			t.Errorf("unexpected proof for %q", s)
		}
	}
}
