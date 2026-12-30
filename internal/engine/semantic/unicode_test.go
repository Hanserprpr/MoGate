package semantic

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUnicodeWords(t *testing.T) {
	for _, s := range []string{"नई किताबें", "নতুন গল্প", "กําลังอ่าน", "عَرَبِيّ", "தமிழ் மொழி", "Cafe\u0301", "图书馆", "ひらがな", "메뉴 검색", "සිංහල", "لغة 1", "第3章", "نص ٢٤", "ปี ๒๕๖๘", "गोदाम 2026"} {
		if !unicodeWords(s) {
			t.Errorf("rejected %q", s)
		}
	}
	for _, s := range []string{"", "books", "หนังสือ\x00", "संगीत\xff", "\u0301a", "ab \u0301", "a\u034f", "名\ufe0f",
		"किताबें\u200d", "စာ\u202e", "لُغة＇", "क्ष %27", "123", "١٢٣", "abc ٢", "書 2\u0301", "書 ②", "甲 2or3", "書 4 SELECT 1", "ภาษา 12.4", "क्ष --", "क्ष +", "क्ष ／", "あ or",
		"书 sélèct", "名前 se\u0301lect", "x\u0301 uNioN", "言葉 ｏｒ", "नाम 𝐒𝐄𝐋𝐄𝐂𝐓", strings.Repeat("क्ष", 256)} {
		if unicodeWords(s) {
			t.Errorf("unexpected proof for %q", s)
		}
	}
}

func TestUnicodeFromContact(t *testing.T) {
	r := httptest.NewRequest("GET", "/catalog", nil)
	for _, valid := range []string{"indexer(at)example.org", "contact+news(AT)mail.example.net", "reader.42(At)example.com"} {
		r.Header.Set("From", valid)
		if !obfuscatedFrom(r, valid) {
			t.Errorf("rejected contact %q", valid)
		}
		if New().VerifyCorazaFP(r, []int{942100}) {
			t.Error("From cannot provide a payload witness")
		}
	}
	for _, invalid := range []string{
		"reader(at)", "(at)example.org", "reader(at)example", "reader(at)example.org extra",
		"reader(at)(at)example.org", "reader(at)example.org@", "reader(at)example.org\t",
		"reader(at)example.org;", "reader%2Eteam(at)example.org", "reader()example.org",
		"reader(at)example..org", "reader--a(at)example.org", "select(at)example.org",
		"version(at)example.org", strings.Repeat("a", 65) + "(at)example.org",
	} {
		r.Header.Set("From", invalid)
		if obfuscatedFrom(r, invalid) {
			t.Errorf("accepted invalid contact %q", invalid)
		}
	}
}
