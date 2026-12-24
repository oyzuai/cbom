// Writes programs that call every public function and method of Go's packages
// about cryptography, each from a function of its own. They are only compiled and
// read, and never run, so what they hand over doesn't matter.
package main

import (
	"encoding/json"
	"fmt"
	"go/importer"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// A report names only the first 20 places that use an algorithm.
const most = 20

func main() {
	root, out := os.Args[1], os.Args[2]
	from := importer.ForCompiler(token.NewFileSet(), "source", nil)
	uses := map[string]string{}
	untried := map[string]string{}
	number := 0
	for _, path := range packages(root) {
		pkg, err := from.Import(path)
		if err != nil {
			untried[path] = err.Error()
			continue
		}
		file, first := newSource(), number+1
		for _, one := range functions(pkg) {
			body, err := file.call(one)
			if err != nil {
				untried[one.name] = err.Error()
				continue
			}
			number++
			use := fmt.Sprintf("use%d", number)
			fmt.Fprintf(&file.text, "//go:noinline\nfunc %s() {\n%s}\n\n", use, body)
			uses[use] = one.name
			if number-first+1 == most {
				file.write(out, first, number)
				file, first = newSource(), number+1
			}
		}
		if number >= first {
			file.write(out, first, number)
		}
	}
	check(json.NewEncoder(os.Stdout).Encode(map[string]any{"uses": uses, "untried": untried}))
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func packages(root string) []string {
	var found []string
	base := filepath.Join(root, "src")
	check(filepath.WalkDir(filepath.Join(base, "crypto"), func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() {
			return nil
		}
		if entry.Name() == "internal" || entry.Name() == "testdata" || strings.HasPrefix(entry.Name(), "_") {
			return filepath.SkipDir
		}
		files, err := filepath.Glob(filepath.Join(path, "*.go"))
		for _, file := range files {
			if !strings.HasSuffix(file, "_test.go") {
				name, _ := filepath.Rel(base, path)
				found = append(found, filepath.ToSlash(name))
				break
			}
		}
		return err
	}))
	return found
}

type function struct {
	name     string
	function *types.Func
	receiver types.Type
}

func functions(pkg *types.Package) []function {
	var found []function
	scope := pkg.Scope()
	for _, name := range scope.Names() {
		switch object := scope.Lookup(name).(type) {
		case *types.Func:
			if object.Exported() {
				found = append(found, function{pkg.Path() + "." + name, object, nil})
			}
		case *types.TypeName:
			named, ok := object.Type().(*types.Named)
			if !object.Exported() || !ok || types.IsInterface(named) || named.TypeParams().Len() > 0 {
				continue
			}
			for one := range named.Methods() {
				if !one.Exported() {
					continue
				}
				receiver, shown := types.Type(named), name
				if _, ok := one.Signature().Recv().Type().(*types.Pointer); ok {
					receiver, shown = types.NewPointer(named), "(*"+name+")"
				}
				found = append(found, function{pkg.Path() + "." + shown + "." + one.Name(), one, receiver})
			}
		}
	}
	sort.Slice(found, func(a, b int) bool { return found[a].name < found[b].name })
	return found
}

// source is one file, with a name of its own for each package it imports.
type source struct {
	imports map[string]string
	text    strings.Builder
}

func newSource() *source {
	return &source{imports: map[string]string{}}
}

// write makes a program of the functions from first to last.
func (s *source) write(out string, first, last int) {
	folder := filepath.Join(out, fmt.Sprintf("uses%d", first))
	check(os.MkdirAll(folder, 0o755))
	check(os.WriteFile(filepath.Join(folder, "main.go"), []byte(s.whole(first, last)), 0o644))
}

func (s *source) whole(first, last int) string {
	var head strings.Builder
	head.WriteString("package main\n\nimport (\n\t\"os\"\n")
	for path, name := range s.imports {
		if strings.Contains(s.text.String(), name+".") {
			fmt.Fprintf(&head, "\t%s %q\n", name, path)
		}
	}
	head.WriteString(")\n\nvar sink any\n\nfunc main() {\n\tswitch os.Args[1] {\n")
	for one := first; one <= last; one++ {
		fmt.Fprintf(&head, "\tcase \"%d\":\n\t\tuse%d()\n", one, one)
	}
	head.WriteString("\t}\n}\n\n")
	return head.String() + s.text.String()
}

func (s *source) qualify(pkg *types.Package) string {
	name, ok := s.imports[pkg.Path()]
	if !ok {
		name = fmt.Sprintf("p%d", len(s.imports))
		s.imports[pkg.Path()] = name
	}
	return name
}

func (s *source) call(one function) (string, error) {
	signature := one.function.Signature()
	if parameters := signature.TypeParams(); parameters.Len() > 0 {
		var chosen []types.Type
		for parameter := range parameters.TypeParams() {
			chosen = append(chosen, parameter.Constraint())
		}
		made, err := types.Instantiate(nil, signature, chosen, true)
		if err != nil {
			return "", err
		}
		signature = made.(*types.Signature)
	}
	var body strings.Builder
	var arguments []string
	declare := func(name string, kind types.Type) error {
		if hidden := unreachable(kind); hidden != "" {
			return fmt.Errorf("takes a type that isn't public: %s", hidden)
		}
		fmt.Fprintf(&body, "\tvar %s %s\n", name, types.TypeString(kind, s.qualify))
		return nil
	}
	for at := range signature.Params().Len() {
		name := fmt.Sprintf("a%d", at)
		if err := declare(name, signature.Params().At(at).Type()); err != nil {
			return "", err
		}
		if signature.Variadic() && at == signature.Params().Len()-1 {
			name += "..."
		}
		arguments = append(arguments, name)
	}
	called := s.qualify(one.function.Pkg()) + "." + one.function.Name()
	if one.receiver != nil {
		if err := declare("r", one.receiver); err != nil {
			return "", err
		}
		called = "r." + one.function.Name()
	}
	results := make([]string, signature.Results().Len())
	for at := range results {
		results[at] = fmt.Sprintf("r%d", at)
	}
	if len(results) > 0 {
		fmt.Fprintf(&body, "\t%s := ", strings.Join(results, ", "))
	} else {
		body.WriteString("\t")
	}
	fmt.Fprintf(&body, "%s(%s)\n", called, strings.Join(arguments, ", "))
	if len(results) > 0 {
		fmt.Fprintf(&body, "\tsink = []any{%s}\n", strings.Join(results, ", "))
	}
	return body.String(), nil
}

// unreachable is a type in this one that another package can't name.
func unreachable(kind types.Type) string {
	switch kind := kind.(type) {
	case *types.Named:
		object := kind.Obj()
		if object.Pkg() != nil && (!object.Exported() || strings.Contains(object.Pkg().Path()+"/", "internal/")) {
			return kind.String()
		}
	case *types.Pointer:
		return unreachable(kind.Elem())
	case *types.Slice:
		return unreachable(kind.Elem())
	case *types.Array:
		return unreachable(kind.Elem())
	}
	return ""
}
