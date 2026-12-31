package semantic

import (
	"strings"
	"testing"
)

func TestMathParagraph(t *testing.T) {
	for _, good := range []string{
		"坐标 $(x_1,y_1)$ 和 $(x_2,y_2)$。",
		"Expand $$(a + b)^{3} = a^3 + 3a^2b + 3ab^2 + b^3$$.",
		`已知 $P=0$，求 $(\alpha+\beta)\cdot z$。`,
		"$(2.5+1.5)/2 = 2$", "向量 $(v_{i})+(w_{j})$。",
		"$(x - y)(x + y)$", "$((m+3)-2)^2$",
	} {
		if !mathParagraph(good, true) {
			t.Errorf("rejected %q", good)
		}
	}
	for _, bad := range []string{
		"", "$x+y$", "$(x)$", "$(unknown)$", "$(word -x)+3$",
		"$(a/b)$", "$(x -y)$", "$(p q)+1$", "$(ab)+c$", "$(x+y) + text$",
		"$(a+b$", "$(a+b)$ and $unfinished", "$(a+b)$ and $(unknown)$", "$(x+)=$",
		"$(x_{2)+1}$", "$(x+1)^{2$", "$(x+y)$ and `other`",
		"$(x+y)$ | other", "$(x+y)$ and ${example}", "$$(x+y)$",
		"$(x+y)$ and ＄（other）", "$(" + strings.Repeat("(", 16) + "x+y" + strings.Repeat(")", 17) + "$",
		"$(x+" + strings.Repeat("2", 512) + ")$",
	} {
		if mathParagraph(bad, true) {
			t.Errorf("unexpected review for %q", bad)
		}
	}
}
