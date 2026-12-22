package sourceguard

// NonTestReferences and its types are the module-wide half of this package:
// where ReachableTokens answers "what does THIS function reach, in ONE
// package", this answers "where in the whole module, outside test files, is
// THIS symbol mentioned at all".
//
// TWO UNITS CONSUME IT. pveforge-bootstrap-test-kdf-cost forbids the roster
// KDF work-factor seam anywhere but internal/roster/secrets.go;
// pveforge-transport-boundary-guard forbids building an HTTP or SSH transport
// anywhere but internal/pve and internal/sshexec. The shape below is the union
// of what those two need, settled before either was written, because a second
// near-identical walker beside this one is the design smell the second unit
// exists to avoid.
//
// WHY A WALK AND NOT ParseDir. parser.ParseDir reads ONE directory,
// non-recursively — it supplies the _test.go filter that ReachableTokens and
// ExportedMethods want, and nothing else. It is also deprecated as of Go 1.22.
// A module-wide guard needs filepath.WalkDir plus parser.ParseFile, which is
// what this is.
//
// WHY QUALIFIED MATCHING IS RESOLVED THROUGH THE FILE'S IMPORTS. Matching a
// selector by its bare Sel name cannot express "net/http.Client": reduced to
// "Client" it also matches pve.Client, proxmox.Client and sshexec.Client. In
// this module that is 2 intended hits against 86 total. Matching the
// qualifier's TEXT instead would be evaded by `import nethttp "net/http"`, so
// Target.ImportPath is resolved against each file's own import declarations.
//
// WHY AllowDirs AND AllowFiles MARK RATHER THAN DROP. This package's standing
// failure mode is a guard that passes by matching nothing (see the package doc
// above: three vacuous assertions in one unit, each caught by mutation rather
// than by the suite). If an allow-list dropped its hits, a caller would need a
// SECOND call to prove its predicate still matches the sites it permits, and
// that second call is the thing an implementor forgets. Marking means one call
// returns both the violations and the proof, so the anti-vacuity assertion is
// a property of the return value rather than of the implementor's memory.

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// skippedDirNames are never descended into: generated or vendored trees, and
// testdata, which holds deliberately odd source that is not part of the
// module's build. A directory with one of these names is skipped UNLESS it is
// the walk root itself, so this package's own fixtures can live under testdata
// and still be walked directly by passing the fixture directory as Root.
// walkNonTest's other skip (a nested module under a top-level dot-directory)
// is NOT name-based, on purpose: see walkNonTest for why a name skip would
// hide compilable source.
var skippedDirNames = map[string]bool{"testdata": true, ".git": true, "vendor": true}

// Target names one symbol to look for. Exactly one of four forms, and the
// form is what stops a bare name colliding with a qualified one:
//
//	Target{Name: "x"}                               a bare identifier `x` that
//	                                                is NOT the Sel of a selector
//	Target{AnyQualifier: true, Name: "Do"}          any selector `<expr>.Do`
//	Target{ImportPath: "net/http", Name: "Client"}  a selector whose left side
//	                                                is THIS file's import name
//	                                                for net/http — alias-proof
//	Target{Literal: true, Name: "DELETE"}           a string literal whose
//	                                                unquoted value is EXACTLY
//	                                                Name ("DELETE" or `DELETE`;
//	                                                not "DELETEX", not an
//	                                                identifier DELETE, not an
//	                                                import path)
type Target struct {
	// ImportPath, when set, matches a selector whose left-hand side is an
	// identifier this file imports that path as, whatever it is named
	// locally.
	ImportPath string
	// AnyQualifier matches a selector with any left-hand side, including a
	// receiver variable or a field. It is the only way to reach a method
	// call, whose receiver's type parsing alone cannot know.
	AnyQualifier bool
	// Literal matches a string literal (interpreted or raw) whose value is
	// exactly Name. It is how a guard sees a method or symbol spelled as
	// DATA — RawRequest(ctx, "DELETE", …), MethodByName("DestroyVM") —
	// which no identifier form can. Exact, never a substring: a computed
	// string ("DEL"+"ETE") is out of its reach.
	Literal bool
	// Name is the identifier, the selector's Sel, or the literal's value.
	// Required.
	Name string
}

func (t Target) String() string {
	switch {
	case t.ImportPath != "":
		return t.ImportPath + "." + t.Name
	case t.AnyQualifier:
		return "*." + t.Name
	case t.Literal:
		return strconv.Quote(t.Name)
	default:
		return t.Name
	}
}

func (t Target) validate() error {
	if t.Name == "" {
		return fmt.Errorf("sourceguard: target %#v has an empty Name", t)
	}
	if t.ImportPath != "" && t.AnyQualifier {
		return fmt.Errorf("sourceguard: target %q sets both ImportPath and AnyQualifier; use one form", t)
	}
	if t.Literal && (t.ImportPath != "" || t.AnyQualifier) {
		return fmt.Errorf("sourceguard: target %q sets Literal with ImportPath or AnyQualifier; a literal has no qualifier, use one form", t)
	}
	return nil
}

// Scope says what to walk and which hits are permitted.
//
// AllowDirs and AllowFiles do NOT drop a hit — they mark it Allowed. See the
// file comment for why. Paths are slash-separated and relative to Root.
type Scope struct {
	// Root is the directory to walk. Required.
	Root string
	// AllowDirs marks every ref in these directories, and below them,
	// Allowed. Use it for a whole in-boundary package.
	AllowDirs []string
	// AllowFiles marks every ref in these exact files Allowed. Path-exact
	// deliberately: a directory prefix here would re-open the whole package
	// to the thing being guarded against.
	AllowFiles []string
	// Flow fills Ref.Flow: for every ref, whether it is the callee of a call
	// and what the code does with that call's error. It is the same walk, with
	// the statement context kept; a guard that asks "is this error refused?"
	// uses it rather than a second walker (a count of references cannot see
	// what a caller does with the error).
	Flow bool
}

// Ref is one reference to one Target.
type Ref struct {
	Target Target
	// File is slash-separated and relative to Scope.Root.
	File string
	Line int
	// Qualifier is the selector's left-hand text as written, which for a
	// method call is the receiver expression and not a package. It is empty
	// for a bare identifier.
	Qualifier string
	// Func is the top-level function declaration the ref sits in: "Name"
	// for a function, "Recv.Name" for a method (the receiver's type name,
	// with any * and type parameters stripped, so (c *T[K]) M is "T.M").
	// A function literal belongs to the declaration that encloses it, so a
	// cobra RunE closure is attributed to its constructor. It is "" at
	// package level: a var initialiser, a type or interface declaration.
	// Several `func init()` or `func _()` in one file share one key, as
	// they share one name: a guard keyed on Func counts them together.
	//
	// It is what lets a guard key an allow-list on (file, function) rather
	// than on the file: a file-level allow cannot see a second function, a
	// wrapper, added to an allowed file.
	Func string
	// Allowed reports whether an AllowDir or AllowFile permitted this ref.
	Allowed bool
	// Flow is set only when Scope.Flow is true.
	Flow Flow
}

// Flow is what the code around one ref does with the call it makes.
//
//	Call       the ref is the callee of a call expression (not a function VALUE:
//	           `g := roster.F`, an argument, a package-level var)
//	Assigned   the call is the only right-hand side of an assignment or
//	           definition with at least two left-hand sides
//	ErrVar     the last left-hand side, when it is a non-blank identifier
//	ErrInArgs  ErrVar is also mentioned in the call's own arguments
//	NextIfErr  the very next statement of the same list is `if <ErrVar> != nil
//	           { ... }` with no init statement and no else
//	Refusers   the callees (as written, "dispatch.Refuse", "refuseIfWrite")
//	           that appear inside a direct `return` of that if's body, whose
//	           LAST argument is exactly the identifier ErrVar. A refuser whose
//	           result is discarded, or applied to another variable, is not listed
type Flow struct {
	Call      bool
	Assigned  bool
	ErrVar    string
	ErrInArgs bool
	NextIfErr bool
	Refusers  []string
	// TypedRefuser is "refuseIfWrite" or "dispatch.Refuse" when the call sits in
	// the right-hand side of an assignment whose error variable reaches, before
	// any other use, `if errors.Is(<it>, ErrWrongPassphrase) { <it> =
	// refuser(..<it>..) }` (or a return of the refuser); "" otherwise. See
	// typedRefusal.
	TypedRefuser string
}

func (r Ref) String() string {
	q := r.Qualifier
	if q != "" {
		q += "."
	}
	return fmt.Sprintf("%s:%d: %s%s (matches %s)", r.File, r.Line, q, r.Target.Name, r.Target)
}

// Result holds every ref found, keyed by file path.
//
// Parsed lists every non-test .go file the walk actually parsed, sorted. It is
// deliberately the LIST and not just a count: a count proves the walk parsed N
// files, it does not prove it parsed the right tree. A caller pins a FLOOR on
// len(Parsed) — not an exact value, so an unrelated new file does not break
// every consumer at once — and asserts Reached on a file far from its own
// package.
type Result struct {
	Refs   map[string][]Ref
	Parsed []string
}

// Violations returns every ref that no AllowDir or AllowFile permitted,
// sorted by file then line.
func (r Result) Violations() []Ref {
	var out []Ref
	for _, refs := range r.Refs {
		for _, ref := range refs {
			if !ref.Allowed {
				out = append(out, ref)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		return out[i].Target.String() < out[j].Target.String()
	})
	return out
}

// Reached reports whether the walk parsed rel, which is slash-separated and
// relative to the Scope's Root.
func (r Result) Reached(rel string) bool {
	i := sort.SearchStrings(r.Parsed, rel)
	return i < len(r.Parsed) && r.Parsed[i] == rel
}

// Allowed returns the permitted refs for one target in one file, which is what
// an anti-vacuity assertion asks for: "the site I deliberately allow is still
// there, so this guard is not passing by matching nothing".
func (r Result) Allowed(file string, t Target) []Ref {
	var out []Ref
	for _, ref := range r.Refs[file] {
		if ref.Allowed && ref.Target == t {
			out = append(out, ref)
		}
	}
	return out
}

// NonTestReferences walks scope.Root, parses every non-test .go file that is
// not inside a skipped directory, and reports every reference to targets.
//
// EVERYTHING THAT COULD MAKE THIS PASS BY FINDING NOTHING IS AN ERROR rather
// than an empty result, matching ReachableTokens' rule that an unmatched root
// must fail loudly: an empty or non-directory Root, no targets, a malformed
// Target, a file in scope that will not parse (never skipped), an AllowDir or
// AllowFile naming a path that is not there, a walk that parses no files, and
// an unaliased import of a target's ImportPath whose last path segment is not
// a Go identifier — that last one because a package's name need not match its
// directory (github.com/suykerbuyk/go-proxmox is package proxmox), which
// parsing alone cannot know, and guessing would silently fail to match.
func NonTestReferences(scope Scope, targets []Target) (Result, error) {
	var zero Result
	if scope.Root == "" {
		return zero, fmt.Errorf("sourceguard: NonTestReferences: empty Root")
	}
	fi, err := os.Stat(scope.Root)
	if err != nil {
		return zero, fmt.Errorf("sourceguard: NonTestReferences: stat Root: %w", err)
	}
	if !fi.IsDir() {
		return zero, fmt.Errorf("sourceguard: NonTestReferences: Root %s is not a directory", scope.Root)
	}
	if len(targets) == 0 {
		return zero, fmt.Errorf("sourceguard: NonTestReferences: no targets — a guard that looks for nothing finds nothing")
	}
	for _, t := range targets {
		if err := t.validate(); err != nil {
			return zero, err
		}
	}
	for _, d := range scope.AllowDirs {
		p := filepath.Join(scope.Root, filepath.FromSlash(d))
		st, serr := os.Stat(p)
		if serr != nil || !st.IsDir() {
			return zero, fmt.Errorf("sourceguard: AllowDir %q is not a directory under %s — has it been renamed?", d, scope.Root)
		}
	}
	for _, f := range scope.AllowFiles {
		p := filepath.Join(scope.Root, filepath.FromSlash(f))
		st, serr := os.Stat(p)
		if serr != nil || st.IsDir() {
			return zero, fmt.Errorf("sourceguard: AllowFile %q is not a file under %s — has it been renamed?", f, scope.Root)
		}
	}

	byName := map[string][]Target{}
	wantPath := map[string]bool{}
	for _, t := range targets {
		byName[t.Name] = append(byName[t.Name], t)
		if t.ImportPath != "" {
			wantPath[t.ImportPath] = true
		}
	}

	res := Result{Refs: map[string][]Ref{}}
	fset := token.NewFileSet()
	walkErr := walkNonTest(scope.Root, func(path, rel string) error {
		if !strings.HasSuffix(path, ".go") {
			return nil
		}

		file, perr := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if perr != nil {
			return fmt.Errorf("sourceguard: parse %s: %w", rel, perr)
		}
		res.Parsed = append(res.Parsed, rel)

		localName, lerr := importNames(file, rel, wantPath)
		if lerr != nil {
			return lerr
		}
		// An import path is a string literal too; it names a package, never
		// a value, so a Literal target must not match it.
		importLit := map[*ast.BasicLit]bool{}
		for _, im := range file.Imports {
			importLit[im.Path] = true
		}

		// A selector's Sel is itself an *ast.Ident and ast.Inspect visits
		// both, so a bare-name target would otherwise match the right-hand
		// side of every qualified reference — exactly the collision
		// Target's three forms exist to prevent. Collect the Sel idents
		// first and skip them in the bare pass.
		selSel := map[*ast.Ident]bool{}
		ast.Inspect(file, func(n ast.Node) bool {
			if se, ok := n.(*ast.SelectorExpr); ok {
				selSel[se.Sel] = true
			}
			return true
		})

		allowed := scope.allows(rel)
		var flows map[ast.Expr]Flow
		if scope.Flow {
			flows = callFlows(file)
		}
		add := func(t Target, pos token.Pos, qual string, callee ast.Expr) {
			r := Ref{
				Target:    t,
				File:      rel,
				Line:      fset.Position(pos).Line,
				Qualifier: qual,
				Func:      enclosingFunc(file, pos),
				Allowed:   allowed,
			}
			if scope.Flow {
				r.Flow = flows[callee]
			}
			res.Refs[rel] = append(res.Refs[rel], r)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.SelectorExpr:
				cands := byName[node.Sel.Name]
				if len(cands) == 0 {
					return true
				}
				qual := ""
				if id, ok := node.X.(*ast.Ident); ok {
					qual = id.Name
				}
				for _, t := range cands {
					switch {
					case t.AnyQualifier:
						add(t, node.Sel.Pos(), qual, node)
					case t.ImportPath != "" && qual != "" && localName[qual] == t.ImportPath:
						add(t, node.Sel.Pos(), qual, node)
					}
				}
			case *ast.Ident:
				if selSel[node] {
					return true
				}
				for _, t := range byName[node.Name] {
					if t.ImportPath == "" && !t.AnyQualifier && !t.Literal {
						add(t, node.Pos(), "", node)
					}
				}
			case *ast.BasicLit:
				if node.Kind != token.STRING || importLit[node] {
					return true
				}
				v, uerr := strconv.Unquote(node.Value)
				if uerr != nil {
					return true
				}
				for _, t := range byName[v] {
					if t.Literal {
						add(t, node.Pos(), "", node)
					}
				}
			}
			return true
		})
		return nil
	})
	if walkErr != nil {
		return zero, walkErr
	}
	sort.Strings(res.Parsed)
	if len(res.Parsed) == 0 {
		return zero, fmt.Errorf("sourceguard: NonTestReferences parsed no non-test .go files under %s — wrong Root?", scope.Root)
	}
	return res, nil
}

// enclosingFunc names the top-level FuncDecl whose span holds pos, in Ref.Func's
// form, or "" when pos is at package level.
func enclosingFunc(file *ast.File, pos token.Pos) string {
	for _, d := range file.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || pos < fd.Pos() || pos >= fd.End() {
			continue
		}
		if fd.Recv == nil || len(fd.Recv.List) == 0 {
			return fd.Name.Name
		}
		return recvTypeName(fd.Recv.List[0].Type) + "." + fd.Name.Name
	}
	return ""
}

// recvTypeName strips a receiver type expression to its type's name:
// *T, T[K], *T[K, V] are all "T".
func recvTypeName(e ast.Expr) string {
	for {
		switch x := e.(type) {
		case *ast.StarExpr:
			e = x.X
		case *ast.ParenExpr:
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.IndexListExpr:
			e = x.X
		case *ast.Ident:
			return x.Name
		default:
			return fmt.Sprintf("%T", e)
		}
	}
}

// importNames maps file's qualifier identifiers to the import paths they
// stand for. An unaliased import is named by its package's own name, which is
// NOT always the last path segment and cannot be learned without reading that
// package; when such an import is one a target cares about, that is an error
// rather than a guess, because guessing wrong means the guard silently misses.
func importNames(file *ast.File, rel string, wantPath map[string]bool) (map[string]string, error) {
	out := map[string]string{}
	for _, im := range file.Imports {
		p := strings.Trim(im.Path.Value, `"`)
		name := ""
		if im.Name != nil {
			name = im.Name.Name
		} else {
			name = p[strings.LastIndex(p, "/")+1:]
			if wantPath[p] && !isGoIdent(name) {
				return nil, fmt.Errorf("sourceguard: %s imports %q with no alias, and its last path segment %q is not an identifier, so the qualifier cannot be resolved — give the import an explicit alias", rel, p, name)
			}
		}
		if name == "." {
			// A dot-import gives its symbols NO qualifier: `import .
			// "net/http"` turns http.Client into a bare `Client`, which an
			// ImportPath target cannot see. That is the same one-line
			// evasion an alias would have been, so it is refused rather
			// than silently missed. Only for paths a target cares about —
			// an unrelated dot-import is nobody's business here.
			if wantPath[p] {
				return nil, fmt.Errorf("sourceguard: %s dot-imports %q, whose symbols then have no qualifier for a guard to match — import it under a name", rel, p)
			}
			continue
		}
		if name == "_" {
			// A blank import binds no identifier, so it can never be a
			// qualifier and never hides a reference.
			continue
		}
		out[name] = p
	}
	return out, nil
}

func (s Scope) allows(rel string) bool {
	for _, f := range s.AllowFiles {
		if rel == f {
			return true
		}
	}
	for _, d := range s.AllowDirs {
		d = strings.TrimSuffix(d, "/")
		if rel == d || strings.HasPrefix(rel, d+"/") {
			return true
		}
	}
	return false
}

func isGoIdent(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		switch {
		case r == '_', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		case i > 0 && r >= '0' && r <= '9':
		default:
			return false
		}
	}
	return true
}

// callFlows maps every callee expression of file (the Fun of a CallExpr) to the
// Flow of its call. A callee not in the map is a value reference.
func callFlows(file *ast.File) map[ast.Expr]Flow {
	out := map[ast.Expr]Flow{}
	quals := rosterQualifiers(file)
	// Every call first, as a bare call...
	ast.Inspect(file, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			out[unparen(c.Fun)] = Flow{Call: true}
		}
		return true
	})
	// ...then, for each statement list, the calls that are the whole right-hand
	// side of an assignment, with what follows them.
	visitList := func(list []ast.Stmt) {
		for i, st := range list {
			as, ok := st.(*ast.AssignStmt)
			if !ok || len(as.Rhs) != 1 || len(as.Lhs) < 2 {
				continue
			}
			call, ok := as.Rhs[0].(*ast.CallExpr)
			if !ok {
				continue
			}
			f := Flow{Call: true, Assigned: true}
			if id, ok := as.Lhs[len(as.Lhs)-1].(*ast.Ident); ok && id.Name != "_" {
				f.ErrVar = id.Name
			}
			if f.ErrVar != "" {
				for _, a := range call.Args {
					ast.Inspect(a, func(n ast.Node) bool {
						if id, ok := n.(*ast.Ident); ok && id.Name == f.ErrVar {
							f.ErrInArgs = true
						}
						return true
					})
				}
				if i+1 < len(list) {
					if ifs, ok := list[i+1].(*ast.IfStmt); ok && ifs.Init == nil && ifs.Else == nil && isNotNil(ifs.Cond, f.ErrVar) {
						f.NextIfErr = true
						for _, bs := range ifs.Body.List {
							if ret, ok := bs.(*ast.ReturnStmt); ok {
								f.Refusers = append(f.Refusers, refusersOf(ret, f.ErrVar)...)
							}
						}
					}
				}
			}
			out[unparen(call.Fun)] = f
		}
	}
	// ...and, for every assignment, the typed-refusal flow of each call nested in
	// its right-hand side: the error variable the assignment stores must reach an
	// `if errors.Is(<that variable>, ErrWrongPassphrase)` whose body refuses THAT
	// variable, before anything else uses it.
	visitGuard := func(list []ast.Stmt) {
		mark := func(rhs ast.Expr, g string) {
			for _, c := range guardedCalls(rhs) {
				f := out[unparen(c.Fun)]
				f.TypedRefuser = g
				out[unparen(c.Fun)] = f
			}
		}
		for i, st := range list {
			// `if err := f(); errors.Is(err, ...) { ... }`: the init binds the
			// decrypt site's own error variable, and its scope is the if. The same
			// first-use and same-error rules apply to the if WITHOUT its init.
			if ifs, ok := st.(*ast.IfStmt); ok && ifs.Init != nil {
				as, ok := ifs.Init.(*ast.AssignStmt)
				if !ok || len(as.Rhs) != 1 {
					continue
				}
				id, ok := as.Lhs[len(as.Lhs)-1].(*ast.Ident)
				if !ok || id.Name == "_" {
					continue
				}
				bare := *ifs
				bare.Init = nil
				if g := typedRefusal([]ast.Stmt{&bare}, id.Name, quals); g != "" {
					mark(as.Rhs[0], g)
				}
				continue
			}
			as, ok := st.(*ast.AssignStmt)
			if !ok || len(as.Rhs) != 1 {
				continue
			}
			id, ok := as.Lhs[len(as.Lhs)-1].(*ast.Ident)
			if !ok || id.Name == "_" {
				continue
			}
			if g := typedRefusal(list[i+1:], id.Name, quals); g != "" {
				mark(as.Rhs[0], g)
			}
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BlockStmt:
			visitList(x.List)
			visitGuard(x.List)
		case *ast.CaseClause:
			visitList(x.Body)
			visitGuard(x.Body)
		case *ast.CommClause:
			visitList(x.Body)
			visitGuard(x.Body)
		}
		return true
	})
	return out
}

// errorPreservingWrappers is the reviewed WHITELIST of functions a decrypting call
// may be nested in without losing its error: the assignment's error variable is
// then the decrypting call's own error. Everything else fails closed (a nested
// call is NOT guarded), because a wrapper may discard the inner error and return
// an unrelated one (the planted discardRoutedClientError case).
//
// The set was derived from the tree: cmd/pveforge has exactly ONE wrapper around
// a decrypting call, withRosterHint(v, err) (target.go), written
// `withRosterHint(pve.NewRoutedClient(...))(rosterPath)` in resolveRoutedClient
// and openRootAccessAndRESTRefusing. It returns the error it was given, adding
// only a pin-tls hint to ErrTLSPinRequired (`%w` keeps the chain), so
// errors.Is(err, ErrWrongPassphrase) on its result is the decrypt error's.
var errorPreservingWrappers = map[string]bool{"withRosterHint": true}

// guardedCalls returns the calls of an assignment's right-hand side whose error
// is the assignment's error variable: the call itself, and, only through a
// whitelisted curried wrapper (`W(inner...)(args)`), the calls that are its
// direct arguments. A call nested in any other call's arguments is not returned.
func guardedCalls(rhs ast.Expr) []*ast.CallExpr {
	c, ok := unparen(rhs).(*ast.CallExpr)
	if !ok {
		return nil
	}
	out := []*ast.CallExpr{c}
	if w, ok := unparen(c.Fun).(*ast.CallExpr); ok {
		fun := unparen(w.Fun)
		if ix, ok := fun.(*ast.IndexExpr); ok { // W[T](...)
			fun = unparen(ix.X)
		}
		if id, ok := fun.(*ast.Ident); ok && errorPreservingWrappers[id.Name] {
			out = append(out, w)
			for _, a := range w.Args {
				out = append(out, guardedCalls(a)...)
			}
		}
	}
	return out
}

// typedRefusal walks the statements that follow an assignment of errVar and
// returns the refuser (as written) the first use of errVar reaches, or "". The
// first statement that mentions errVar must be one of:
//   - `if errVar != nil { ... }` (no init, no else): the walk continues in its body;
//   - `errVar = f(..., errVar, ...)`: a wrap that keeps the error; the walk goes on;
//   - `if errors.Is(errVar, ...ErrWrongPassphrase) { ... }` (no init, no else)
//     whose body assigns errVar from, or returns, a call named refuseIfWrite or
//     dispatch.Refuse that mentions errVar in its arguments: the answer.
//
// Any other statement that mentions errVar (a return of it, a use as another
// call's argument, a different condition) ends the walk with "".
func typedRefusal(list []ast.Stmt, errVar string, quals map[string]bool) string {
	for _, st := range list {
		if !mentions(st, errVar) {
			continue
		}
		switch x := st.(type) {
		case *ast.IfStmt:
			if x.Init != nil || x.Else != nil {
				return ""
			}
			if isNotNil(x.Cond, errVar) {
				return typedRefusal(x.Body.List, errVar, quals)
			}
			if isErrorsIsWrong(x.Cond, errVar, quals) {
				return refusalIn(x.Body.List, errVar)
			}
			return ""
		case *ast.AssignStmt:
			if len(x.Lhs) == 1 && len(x.Rhs) == 1 {
				if l, ok := x.Lhs[0].(*ast.Ident); ok && l.Name == errVar {
					if c, ok := x.Rhs[0].(*ast.CallExpr); ok && argMentions(c, errVar) {
						continue
					}
				}
			}
			return ""
		default:
			return ""
		}
	}
	return ""
}

// isErrorsIsWrong reports whether cond is errors.Is(errVar, <...>ErrWrongPassphrase).
func isErrorsIsWrong(cond ast.Expr, errVar string, quals map[string]bool) bool {
	c, ok := unparen(cond).(*ast.CallExpr)
	if !ok || exprText(unparen(c.Fun)) != "errors.Is" || len(c.Args) != 2 {
		return false
	}
	id, ok := c.Args[0].(*ast.Ident)
	if !ok || id.Name != errVar {
		return false
	}
	// The second argument must be exactly the roster package's sentinel: a
	// selector whose qualifier is a name THIS file binds to the roster import
	// (alias honoured), not another package's ErrWrongPassphrase and not a local
	// variable that happens to be called roster.
	sel, ok := unparen(c.Args[1]).(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "ErrWrongPassphrase" {
		return false
	}
	q, ok := unparen(sel.X).(*ast.Ident)
	return ok && quals[q.Name]
}

// rosterPkgPath is the one package whose ErrWrongPassphrase the typed refusal is about.
const rosterPkgPath = "github.com/suykerbuyk/pveforge/internal/roster"

// rosterQualifiers returns the identifiers that, in file, stand for the roster
// package: its import name (the alias if there is one, else "roster"), minus any
// name the file also declares locally (a parameter, `:=`, var or range variable
// of that name could shadow the package, so the file fails closed for it).
func rosterQualifiers(file *ast.File) map[string]bool {
	out := map[string]bool{}
	for _, im := range file.Imports {
		if strings.Trim(im.Path.Value, `"`) != rosterPkgPath {
			continue
		}
		name := "roster"
		if im.Name != nil {
			name = im.Name.Name
		}
		if name != "_" && name != "." {
			out[name] = true
		}
	}
	if len(out) == 0 {
		return out
	}
	drop := func(id *ast.Ident) {
		if id != nil {
			delete(out, id.Name)
		}
	}
	fields := func(fl *ast.FieldList) {
		if fl != nil {
			for _, f := range fl.List {
				for _, n := range f.Names {
					drop(n)
				}
			}
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			if x.Tok == token.DEFINE {
				for _, l := range x.Lhs {
					if id, ok := l.(*ast.Ident); ok {
						drop(id)
					}
				}
			}
		case *ast.ValueSpec:
			for _, id := range x.Names {
				drop(id)
			}
		case *ast.RangeStmt:
			if x.Tok == token.DEFINE {
				if id, ok := x.Key.(*ast.Ident); ok {
					drop(id)
				}
				if id, ok := x.Value.(*ast.Ident); ok {
					drop(id)
				}
			}
		case *ast.FuncDecl:
			fields(x.Recv)
			fields(x.Type.Params)
			fields(x.Type.Results)
		case *ast.FuncLit:
			fields(x.Type.Params)
			fields(x.Type.Results)
		}
		return true
	})
	return out
}

// rebinds reports whether n declares or assigns the identifier name anywhere
// inside it (`name := ..`, `name = ..`, `var name`, a range variable), at any
// nesting depth.
func rebinds(n ast.Node, name string) bool {
	found := false
	hit := func(e ast.Expr) {
		if id, ok := e.(*ast.Ident); ok && id.Name == name {
			found = true
		}
	}
	ast.Inspect(n, func(m ast.Node) bool {
		switch x := m.(type) {
		case *ast.AssignStmt:
			for _, l := range x.Lhs {
				hit(l)
			}
		case *ast.ValueSpec:
			for _, id := range x.Names {
				hit(id)
			}
		case *ast.RangeStmt:
			if x.Key != nil {
				hit(x.Key)
			}
			if x.Value != nil {
				hit(x.Value)
			}
		case *ast.IncDecStmt:
			hit(x.X)
		}
		return !found
	})
	return found
}

func argMentions(c *ast.CallExpr, name string) bool {
	for _, a := range c.Args {
		if mentions(a, name) {
			return true
		}
	}
	return false
}

// refusalIn finds, in the body of the typed branch, `errVar = R(..errVar..)` or
// `return ..R(..errVar..)..` with R = refuseIfWrite or dispatch.Refuse.
func refusalIn(list []ast.Stmt, errVar string) string {
	found := ""
	look := func(e ast.Expr) {
		ast.Inspect(e, func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok {
				if t := exprText(unparen(c.Fun)); (t == "refuseIfWrite" || t == "dispatch.Refuse") && argMentions(c, errVar) {
					found = t
				}
			}
			return found == ""
		})
	}
	for _, st := range list {
		if found != "" {
			break
		}
		switch x := st.(type) {
		case *ast.AssignStmt:
			if len(x.Lhs) == 1 && len(x.Rhs) == 1 {
				if l, ok := x.Lhs[0].(*ast.Ident); ok && l.Name == errVar {
					look(x.Rhs[0])
				}
			}
		case *ast.ReturnStmt:
			for _, r := range x.Results {
				look(r)
			}
		}
		// The error variable must stay the SAME object up to the refusal: a
		// redeclaration (`err := other`) or reassignment (`err = other`), at any
		// depth, in a statement that is not itself the refusal, invalidates it.
		if found == "" && rebinds(st, errVar) {
			return ""
		}
	}
	return found
}

// mentions reports whether n contains an identifier or selector named name.
func mentions(n ast.Node, name string) bool {
	found := false
	ast.Inspect(n, func(m ast.Node) bool {
		switch x := m.(type) {
		case *ast.Ident:
			if x.Name == name {
				found = true
			}
		}
		return !found
	})
	return found
}

func unparen(e ast.Expr) ast.Expr {
	for {
		p, ok := e.(*ast.ParenExpr)
		if !ok {
			return e
		}
		e = p.X
	}
}

// isNotNil reports whether cond is `<name> != nil`.
func isNotNil(cond ast.Expr, name string) bool {
	be, ok := unparen(cond).(*ast.BinaryExpr)
	if !ok || be.Op != token.NEQ {
		return false
	}
	x, ok1 := be.X.(*ast.Ident)
	y, ok2 := be.Y.(*ast.Ident)
	return ok1 && ok2 && x.Name == name && y.Name == "nil"
}

// refusersOf lists, as written, every call inside ret's results whose last
// argument is exactly the identifier errVar.
func refusersOf(ret *ast.ReturnStmt, errVar string) []string {
	var out []string
	for _, r := range ret.Results {
		ast.Inspect(r, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok || len(c.Args) == 0 {
				return true
			}
			if id, ok := c.Args[len(c.Args)-1].(*ast.Ident); ok && id.Name == errVar {
				out = append(out, exprText(c.Fun))
			}
			return true
		})
	}
	return out
}

// exprText prints a callee as written: `f`, `pkg.F`, `a.b.F`.
func exprText(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return exprText(x.X) + "." + x.Sel.Name
	}
	return fmt.Sprintf("%T", e)
}
