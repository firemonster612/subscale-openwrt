// Check the single-owner rules that depend on Go syntax.
package main

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

type ownerRule struct {
	Name, Pattern, Remedy string
	Applies, Allowed      []string
}

func main() {
	var rules []ownerRule
	if err := json.NewDecoder(os.Stdin).Decode(&rules); err != nil {
		fmt.Fprintln(os.Stderr, "Fix the ownership rule JSON emitted by single_owner.py:", err)
		os.Exit(1)
	}
	files, sources := harnessSources()
	scenarioScope := ast.NewScope(nil)
	for _, file := range sources {
		if filepath.Dir(files.PositionFor(file.Pos(), false).Filename) != "harness/scenario" {
			continue
		}
		for _, obj := range file.Scope.Objects {
			if obj.Kind == ast.Con {
				scenarioScope.Insert(obj)
			}
		}
	}
	failed := false
	for _, file := range sources {
		filename := files.PositionFor(file.Pos(), false).Filename
		failed = !checkOwnership(files, file, filename, rules, scenarioScope) || failed
	}
	if failed {
		os.Exit(1)
	}
}

func pathMatches(filename string, globs []string) bool {
	for _, glob := range globs {
		directory, pattern := path.Split(glob)
		if strings.HasPrefix(filename, directory) {
			if matched, _ := path.Match(pattern, path.Base(filename)); matched && (strings.Contains(pattern, "*") || filename == glob) {
				return true
			}
		}
	}
	return false
}

func importName(spec *ast.ImportSpec) string {
	if spec.Name != nil {
		return spec.Name.Name
	}
	name, _ := strconv.Unquote(spec.Path.Value)
	return path.Base(name)
}

func packageCall(call *ast.CallExpr, imports []*ast.ImportSpec, pkg, member string) bool {
	var qualifier string
	switch fn := ast.Unparen(call.Fun).(type) {
	case *ast.SelectorExpr:
		id, ok := ast.Unparen(fn.X).(*ast.Ident)
		if !ok || id.Obj != nil || fn.Sel.Name != member {
			return false
		}
		qualifier = id.Name
	case *ast.Ident:
		if fn.Name != member || fn.Obj != nil {
			return false
		}
		qualifier = "."
	default:
		return false
	}
	for _, spec := range imports {
		name, _ := strconv.Unquote(spec.Path.Value)
		if name == pkg && importName(spec) == qualifier {
			return true
		}
	}
	return false
}

func omitEnv(call *ast.CallExpr, imports []*ast.ImportSpec) bool {
	if len(call.Args) != 1 || !packageCall(call, imports, "os", "Getenv") {
		return false
	}
	arg, ok := ast.Unparen(call.Args[0]).(*ast.BasicLit)
	if !ok || arg.Kind != token.STRING {
		return false
	}
	value, _ := strconv.Unquote(arg.Value)
	return strings.HasPrefix(value, "OMIT_")
}

func oneInDraw(draw, want ast.Expr) bool {
	lit, ok := ast.Unparen(want).(*ast.BasicLit)
	if !ok || lit.Kind != token.INT {
		return false
	}
	value, err := strconv.ParseUint(lit.Value, 0, 64)
	if err != nil || value != 0 {
		return false
	}
	call, ok := ast.Unparen(draw).(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false
	}
	switch fn := ast.Unparen(call.Fun).(type) {
	case *ast.SelectorExpr:
		return fn.Sel.Name == "Intn"
	case *ast.Ident:
		return fn.Name == "Intn"
	}
	return false
}

func checkCall(file *ast.File, matches func(*ast.CallExpr) bool, report func(token.Pos)) {
	ast.Inspect(file, func(node ast.Node) bool {
		if call, ok := node.(*ast.CallExpr); ok && matches(call) {
			report(call.Pos())
		}
		return true
	})
}

var clockWord = regexp.MustCompile(`(?i)\b(?:fake[ -]clock|simulated[ -]clock|monotonic|wall[ -](?:time|clock)|real[ -](?:time|clock))\b`)

func clockAnnotations(files *token.FileSet, file *ast.File) map[int]bool {
	lines := map[int]bool{}
	for _, group := range file.Comments {
		for _, comment := range group.List {
			first := files.PositionFor(comment.Pos(), false).Line
			for i, line := range strings.Split(comment.Text, "\n") {
				if clockWord.MatchString(line) {
					lines[first+i] = true
				}
			}
		}
	}
	return lines
}

func scenarioReceiver(expr ast.Expr) bool {
	switch x := ast.Unparen(expr).(type) {
	case *ast.SelectorExpr:
		return x.Sel.Name == "def" || x.Sel.Name == "scenario"
	case *ast.Ident:
		if x.Obj == nil {
			return x.Name == "def" || x.Name == "scenario"
		}
		switch decl := x.Obj.Decl.(type) {
		case *ast.Field:
			return scenarioType(decl.Type)
		case *ast.ValueSpec:
			return scenarioType(decl.Type)
		case *ast.AssignStmt:
			if value, ok := initialValue(x.Obj).(*ast.CompositeLit); ok {
				return scenarioType(value.Type)
			}
		}
		return x.Name == "def" || x.Name == "scenario"
	}
	return false
}

// initialValue returns the expression obj's declaration assigns to it, or nil.
func initialValue(obj *ast.Object) ast.Expr {
	switch decl := obj.Decl.(type) {
	case *ast.ValueSpec:
		for i, id := range decl.Names {
			if id.Obj == obj && i < len(decl.Values) {
				return ast.Unparen(decl.Values[i])
			}
		}
	case *ast.AssignStmt:
		for i, lhs := range decl.Lhs {
			if id, ok := lhs.(*ast.Ident); ok && id.Obj == obj && i < len(decl.Rhs) {
				return ast.Unparen(decl.Rhs[i])
			}
		}
	}
	return nil
}

func scenarioType(expr ast.Expr) bool {
	if ptr, ok := expr.(*ast.StarExpr); ok {
		expr = ptr.X
	}
	id, ok := expr.(*ast.Ident)
	return ok && (id.Name == "scenarioDef" || id.Name == "scenarioRun")
}

func nonemptyString(expr ast.Expr, scope *ast.Scope, seen map[*ast.Object]bool) bool {
	switch x := ast.Unparen(expr).(type) {
	case *ast.BasicLit:
		text, err := strconv.Unquote(x.Value)
		return x.Kind == token.STRING && err == nil && text != ""
	case *ast.BinaryExpr:
		return x.Op == token.ADD && (nonemptyString(x.X, scope, seen) || nonemptyString(x.Y, scope, seen))
	case *ast.Ident:
		obj := x.Obj
		if obj == nil {
			obj = scope.Lookup(x.Name)
		}
		if obj == nil || obj.Kind != ast.Con || seen[obj] {
			return false
		}
		seen[obj] = true
		value := initialValue(obj)
		return value != nil && nonemptyString(value, scope, seen)
	}
	return false
}

func scenarioName(name ast.Expr) bool {
	switch x := ast.Unparen(name).(type) {
	case *ast.SelectorExpr:
		return x.Sel.Name == "name" && scenarioReceiver(x.X)
	case *ast.Ident:
		if x.Name == "scenarioName" {
			return true
		}
		if x.Obj != nil {
			if _, ok := x.Obj.Decl.(*ast.AssignStmt); ok {
				if field, ok := initialValue(x.Obj).(*ast.SelectorExpr); ok {
					return field.Sel.Name == "name" && scenarioReceiver(field.X)
				}
			}
		}
	}
	return false
}

func checkScenarioNames(file *ast.File, scope *ast.Scope, report func(token.Pos)) {
	// Registering a name only assigns a field. The rule looks for branches on it.
	comparesName := func(name, value ast.Expr) bool {
		// Registry validation may check for an empty name.
		return scenarioName(name) && nonemptyString(value, scope, map[*ast.Object]bool{})
	}
	ast.Inspect(file, func(node ast.Node) bool {
		switch expr := node.(type) {
		case *ast.BinaryExpr:
			switch expr.Op {
			case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
				if comparesName(expr.X, expr.Y) || comparesName(expr.Y, expr.X) {
					report(expr.Pos())
				}
			}
		case *ast.SwitchStmt:
			if expr.Tag == nil {
				break
			}
			for _, stmt := range expr.Body.List {
				for _, value := range stmt.(*ast.CaseClause).List {
					if comparesName(expr.Tag, value) {
						report(value.Pos())
					}
				}
			}
		}
		return true
	})
}

func fieldValuesType(expr ast.Expr) bool {
	id, ok := ast.Unparen(expr).(*ast.Ident)
	return ok && id.Name == "fieldValues"
}

func oracleWireMap(expr ast.Expr) bool {
	switch x := ast.Unparen(expr).(type) {
	case *ast.SelectorExpr:
		// In oracle, fields.values is the checked wrapper's wire map.
		return x.Sel.Name == "values"
	case *ast.CompositeLit:
		return fieldValuesType(x.Type)
	case *ast.CallExpr:
		id, ok := ast.Unparen(x.Fun).(*ast.Ident)
		return ok && (fieldValuesType(id) || id.Name == "make" && len(x.Args) > 0 && fieldValuesType(x.Args[0]))
	case *ast.Ident:
		// Follow earlier declarations only, so even invalid initializer cycles terminate.
		if x.Obj == nil || x.Obj.Pos() >= x.Pos() {
			return false
		}
		switch decl := x.Obj.Decl.(type) {
		case *ast.Field:
			return fieldValuesType(decl.Type)
		case *ast.ValueSpec:
			if fieldValuesType(decl.Type) {
				return true
			}
		}
		return oracleWireMap(initialValue(x.Obj))
	}
	return false
}

func checkOwnership(files *token.FileSet, file *ast.File, filename string, rules []ownerRule, scenarioScope *ast.Scope) bool {
	clean := true
	for _, rule := range rules {
		if !pathMatches(filename, rule.Applies) || pathMatches(filename, rule.Allowed) {
			continue
		}
		report := func(pos token.Pos) {
			at := files.PositionFor(pos, false)
			fmt.Fprintf(os.Stderr, "single-owner %s: %s: %s\n", rule.Name, at, rule.Remedy)
			clean = false
		}
		switch rule.Pattern {
		case "scenario import":
			for _, spec := range file.Imports {
				if name, _ := strconv.Unquote(spec.Path.Value); name == "subscale/harness/scenario" {
					report(spec.Pos())
				}
			}
		case "undocumented sleep":
			lines := clockAnnotations(files, file)
			ast.Inspect(file, func(node ast.Node) bool {
				if call, ok := node.(*ast.CallExpr); ok && packageCall(call, file.Imports, "time", "Sleep") {
					line := files.PositionFor(call.Pos(), false).Line
					if !lines[line] && !lines[line-1] {
						report(call.Pos())
					}
				}
				return true
			})
		case "scenario name comparison":
			checkScenarioNames(file, scenarioScope, report)
		case "oracle wire map index":
			ast.Inspect(file, func(node ast.Node) bool {
				if index, ok := node.(*ast.IndexExpr); ok && oracleWireMap(index.X) {
					report(index.Pos())
				}
				return true
			})
		case "scenario omission env":
			checkCall(file, func(call *ast.CallExpr) bool { return omitEnv(call, file.Imports) }, report)
		case "oracle one-in draw":
			ast.Inspect(file, func(node ast.Node) bool {
				if expr, ok := node.(*ast.BinaryExpr); ok && expr.Op == token.EQL &&
					(oneInDraw(expr.X, expr.Y) || oneInDraw(expr.Y, expr.X)) {
					report(expr.Pos())
				}
				return true
			})
		case "check command registration":
			checkCall(file, func(call *ast.CallExpr) bool {
				return packageCall(call, file.Imports, "subscale/harness/command", "Register")
			}, report)
		default:
			fmt.Fprintf(os.Stderr, "single-owner %s: unknown Go matcher %q\n", rule.Name, rule.Pattern)
			clean = false
		}
	}
	return clean
}
