package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNoDirectMasterConfigWrites — единственная точка записи config.json мастера
// это writeMasterConfigAtomic/rewriteMasterOutbound (задача 1.2.4 #5).
// Ни один непакетный .go файл в internal/api не должен звать os.WriteFile с путём
// config.json или переменной masterConfigPath — это дубли мимо атомарной записи
// (баг MTU: shell-heredoc/os.WriteFile молча глотали ошибку → «mtu ok» при незаписи).
func TestNoDirectMasterConfigWrites(t *testing.T) {
	fset := token.NewFileSet()
	root := "."
	// запрещённые идентификаторы первого аргумента os.WriteFile
	forbidden := map[string]bool{"masterConfigPath": true}
	violations := []string{}
	walkErr := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		// только пакет api (внутренние поддиректории в internal/api нет, но на всякий)
		file, perr := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if perr != nil {
			return perr
		}
		ast.Inspect(file, func(n ast.Node) bool {
			ce, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			// os.WriteFile(...)
			sel, ok := ce.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel == nil || sel.Sel.Name != "WriteFile" {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok || pkg.Name != "os" {
				return true
			}
			if len(ce.Args) < 1 {
				return true
			}
			// первый аргумент — путь
			switch arg := ce.Args[0].(type) {
			case *ast.Ident:
				if forbidden[arg.Name] {
					violations = append(violations, fset.Position(ce.Pos()).String()+": os.WriteFile("+arg.Name+", ...)")
				}
			case *ast.BasicLit:
				val := strings.Trim(arg.Value, `"`)
				if strings.HasSuffix(val, "config.json") || strings.Contains(val, "xray/config.json") {
					violations = append(violations, fset.Position(ce.Pos()).String()+": os.WriteFile("+val+", ...)")
				}
			}
			return true
		})
		return nil
	})
	if walkErr != nil {
		t.Fatal(walkErr)
	}
	for _, v := range violations {
		t.Errorf("запрет прямого os.WriteFile в config.json мастера (нужна writeMasterConfigAtomic): %s", v)
	}
}
