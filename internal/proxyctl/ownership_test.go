package proxyctl

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// mutators sono le primitive che cambiano davvero la configurazione di rete del
// Mac. Una volta esistito un coordinatore, chiamarle direttamente da un altro
// pacchetto significa riaprire la corsa fra guard, app e CLI.
var mutators = map[string]bool{
	"EnableSOCKS": true,
	"Disable":     true,
}

// ownersAllowed sono le uniche directory che possono nominare quelle primitive.
var ownersAllowed = map[string]bool{
	"internal/proxyctl": true,
	"internal/sysproxy": true,
}

func TestOnlyTheCoordinatorMutatesTheSystemProxy(t *testing.T) {
	root := repoRoot(t)
	fset := token.NewFileSet()
	var offenders []string

	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); name == ".git" || name == "bin" || name == "SmartLB.app" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		if ownersAllowed[filepath.ToSlash(filepath.Dir(rel))] {
			return nil
		}
		file, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			return perr
		}
		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok || pkg.Name != "sysproxy" || !mutators[sel.Sel.Name] {
				return true
			}
			offenders = append(offenders,
				rel+":"+strconv.Itoa(fset.Position(sel.Pos()).Line)+" sysproxy."+sel.Sel.Name)
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("scansione sorgenti: %v", err)
	}
	if len(offenders) > 0 {
		t.Fatalf("mutazione diretta del proxy fuori dal coordinatore:\n  %s",
			strings.Join(offenders, "\n  "))
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod non trovato risalendo dall'albero dei sorgenti")
		}
		dir = parent
	}
}
