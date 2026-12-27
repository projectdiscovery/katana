package destructive

import (
	"fmt"
	"testing"
)

func TestZZProbe(t *testing.T) {
	for _, s := range []string{"Annuler", "Abbrechen", "Cancel", "Wissen", "Delete账户", "Delete 账户"} {
		fmt.Printf("Label(%q) = %v\n", s, Label(s))
	}
	for _, s := range []string{"/users?删除=1", "/guide#delete", "/wissen/", "/admin?action=delete%", "/plans?pay=50%", "/shop?购买=1"} {
		fmt.Printf("URL(%q) = %v\n", s, URL(s))
	}
	for _, s := range []string{"/wissen/search"} {
		fmt.Printf("Target(%q) = %v\n", s, Target(s))
	}
}
