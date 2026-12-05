// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

package rego

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/resolver"
)

type funcResolver struct {
	mu    sync.Mutex
	calls []string
	fn    func(context.Context, resolver.Input) (resolver.Result, error)
}

func (r *funcResolver) Eval(ctx context.Context, in resolver.Input) (resolver.Result, error) {
	r.mu.Lock()
	r.calls = append(r.calls, in.Ref.String())
	r.mu.Unlock()
	return r.fn(ctx, in)
}

func (r *funcResolver) callCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

func TestInputEvalResolverBasicAndMerge(t *testing.T) {
	ctx := context.Background()

	t.Run("sibling field does not trigger leaf resolver", func(t *testing.T) {
		bodyRes := &funcResolver{
			fn: func(context.Context, resolver.Input) (resolver.Result, error) {
				return resolver.Result{Value: ast.String("secret")}, nil
			},
		}
		pq, err := New(
			Query("data.test.allow"),
			Module("test.rego", `package test
import rego.v1
allow if { input.http.method == "POST" }`),
		).PrepareForEval(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rs, err := pq.Eval(ctx,
			EvalInput(map[string]any{"http": map[string]any{"method": "POST", "path": "/"}}),
			EvalResolver(ast.MustParseRef("input.http.body"), bodyRes),
		)
		if err != nil {
			t.Fatal(err)
		}
		if len(rs) != 1 || rs[0].Expressions[0].Value != true {
			t.Fatalf("unexpected result: %v", rs)
		}
		if bodyRes.callCount() != 0 {
			t.Fatalf("expected 0 resolver calls, got %d", bodyRes.callCount())
		}
	})

	t.Run("leaf resolver overrides placeholder and merges into parent object", func(t *testing.T) {
		bodyRes := &funcResolver{
			fn: func(context.Context, resolver.Input) (resolver.Result, error) {
				return resolver.Result{Value: ast.String("secret")}, nil
			},
		}
		pq, err := New(
			Query("data.test.out"),
			Module("test.rego", `package test
import rego.v1
out := {
	"direct": input.http.body,
	"merged": input.http,
	"count": count(input.http),
	"via_get": object.get(input.http, "body", ""),
}`),
		).PrepareForEval(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rs, err := pq.Eval(ctx,
			EvalInput(map[string]any{"http": map[string]any{"method": "POST", "body": ""}}),
			EvalResolver(ast.MustParseRef("input.http.body"), bodyRes),
		)
		if err != nil {
			t.Fatal(err)
		}
		got := rs[0].Expressions[0].Value.(map[string]any)
		if got["direct"] != "secret" {
			t.Fatalf("direct = %v, want secret", got["direct"])
		}
		if got["via_get"] != "secret" {
			t.Fatalf("via_get = %v, want secret", got["via_get"])
		}
		merged := got["merged"].(map[string]any)
		if merged["method"] != "POST" || merged["body"] != "secret" {
			t.Fatalf("merged = %v, want method=POST body=secret", merged)
		}
	})

	t.Run("bare input does not fire resolvers", func(t *testing.T) {
		bodyRes := &funcResolver{
			fn: func(context.Context, resolver.Input) (resolver.Result, error) {
				return resolver.Result{Value: ast.String("secret")}, nil
			},
		}
		pq, err := New(
			Query("data.test.res"),
			Module("test.rego", `package test
import rego.v1
res := object.get(input, "resource", {})`),
		).PrepareForEval(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rs, err := pq.Eval(ctx,
			EvalInput(map[string]any{"resource": map[string]any{"name": "db"}}),
			EvalResolver(ast.MustParseRef("input.http.body"), bodyRes),
		)
		if err != nil {
			t.Fatal(err)
		}
		if got := rs[0].Expressions[0].Value.(map[string]any)["name"]; got != "db" {
			t.Fatalf("got %v, want db", got)
		}
		if bodyRes.callCount() != 0 {
			t.Fatalf("expected 0 resolver calls for bare input, got %d", bodyRes.callCount())
		}
	})

	t.Run("nil input still resolves external input ref", func(t *testing.T) {
		res := &funcResolver{
			fn: func(context.Context, resolver.Input) (resolver.Result, error) {
				return resolver.Result{Value: ast.String("ok")}, nil
			},
		}
		pq, err := New(
			Query("data.test.val"),
			Module("test.rego", `package test
val := input.lazy`),
		).PrepareForEval(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rs, err := pq.Eval(ctx, EvalResolver(ast.MustParseRef("input.lazy"), res))
		if err != nil {
			t.Fatal(err)
		}
		if len(rs) != 1 || rs[0].Expressions[0].Value != "ok" {
			t.Fatalf("unexpected result: %v", rs)
		}
	})
}

func TestInputEvalResolverPrefixAndReachability(t *testing.T) {
	ctx := context.Background()

	makeHookResolver := func(values map[string]ast.Value, errs map[string]error) *funcResolver {
		return &funcResolver{
			fn: func(_ context.Context, in resolver.Input) (resolver.Result, error) {
				if len(in.Ref) < 3 {
					return resolver.Result{}, errors.New("dynamic hook reference")
				}
				name, ok := in.Ref[2].Value.(ast.String)
				if !ok {
					return resolver.Result{}, errors.New("dynamic hook reference")
				}
				if err := errs[string(name)]; err != nil {
					return resolver.Result{}, err
				}
				val, ok := values[string(name)]
				if !ok {
					return resolver.Result{}, fmt.Errorf("missing hook %q", string(name))
				}
				return resolver.Result{
					Value: ast.NewObject(ast.Item(ast.StringTerm(string(name)), ast.NewTerm(val))),
				}, nil
			},
		}
	}

	t.Run("unreached branches and else chains do not fire resolver", func(t *testing.T) {
		hooks := makeHookResolver(map[string]ast.Value{
			"resolve_node": ast.MustParseTerm(`{"cluster":"prod"}`).Value,
		}, nil)
		pq, err := New(
			Query("data.test.decision"),
			Module("test.rego", `package test
import rego.v1

allowed if { input.user == "alice" }
allowed if { input.hooks.resolve_node.cluster == "prod" }

guarded if {
	input.env == "prod"
	input.hooks.resolve_node.cluster == "prod"
}

decision := "allow" if {
	allowed
} else := "block" if {
	guarded
}`),
		).PrepareForEval(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rs, err := pq.Eval(ctx,
			EvalInput(map[string]any{"user": "alice", "env": "staging"}),
			EvalResolver(ast.MustParseRef("input.hooks"), hooks),
		)
		if err != nil {
			t.Fatal(err)
		}
		if len(rs) != 1 || rs[0].Expressions[0].Value != "allow" {
			t.Fatalf("unexpected result: %v", rs)
		}
		if hooks.callCount() != 0 {
			t.Fatalf("expected 0 hook calls on unreached branch, got %d (%v)", hooks.callCount(), hooks.calls)
		}
	})

	t.Run("indexed multi-rule policy still matches resolved input", func(t *testing.T) {
		var buf strings.Builder
		buf.WriteString("package test\nimport rego.v1\n\n")
		for i := range 20 {
			fmt.Fprintf(&buf, "cluster_match if {\n\tinput.hooks.resolve_node.cluster == \"cluster-%02d\"\n}\n\n", i)
		}
		buf.WriteString("decision := \"allow\" if { cluster_match } else := \"block\"\n")

		hooks := makeHookResolver(map[string]ast.Value{
			"resolve_node": ast.MustParseTerm(`{"cluster":"cluster-15"}`).Value,
		}, nil)
		pq, err := New(
			Query("data.test.decision"),
			Module("test.rego", buf.String()),
		).PrepareForEval(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rs, err := pq.Eval(ctx,
			EvalInput(map[string]any{}),
			EvalResolver(ast.MustParseRef("input.hooks"), hooks),
		)
		if err != nil {
			t.Fatal(err)
		}
		if len(rs) != 1 || rs[0].Expressions[0].Value != "allow" {
			t.Fatalf("unexpected result: %v", rs)
		}
	})

	t.Run("dynamic key resolves static bound hook name", func(t *testing.T) {
		hooks := makeHookResolver(map[string]ast.Value{
			"risk": ast.MustParseTerm(`{"score":9}`).Value,
		}, nil)
		pq, err := New(
			Query("data.test.score"),
			Module("test.rego", `package test
import rego.v1
score := s if {
	k := "risk"
	s := input.hooks[k].score
}`),
		).PrepareForEval(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rs, err := pq.Eval(ctx,
			EvalInput(map[string]any{}),
			EvalResolver(ast.MustParseRef("input.hooks"), hooks),
		)
		if err != nil {
			t.Fatal(err)
		}
		if len(rs) != 1 || fmt.Sprint(rs[0].Expressions[0].Value) != "9" {
			t.Fatalf("unexpected result: %v", rs)
		}
	})

	t.Run("resolver error fails closed inside negation", func(t *testing.T) {
		boom := errors.New("hook backend timeout")
		hooks := makeHookResolver(nil, map[string]error{"risk": boom})
		pq, err := New(
			Query("data.test.allow"),
			Module("test.rego", `package test
import rego.v1
allow if { not input.hooks.risk.blocked }`),
		).PrepareForEval(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, err = pq.Eval(ctx,
			EvalInput(map[string]any{}),
			EvalResolver(ast.MustParseRef("input.hooks"), hooks),
		)
		if !errors.Is(err, boom) {
			t.Fatalf("got err %v, want %v", err, boom)
		}
	})

	t.Run("canceled context fails closed inside negation", func(t *testing.T) {
		canceledCtx, cancel := context.WithCancel(ctx)
		cancel()
		hooks := &funcResolver{
			fn: func(ctx context.Context, _ resolver.Input) (resolver.Result, error) {
				return resolver.Result{}, ctx.Err()
			},
		}
		pq, err := New(
			Query("data.test.allow"),
			Module("test.rego", `package test
import rego.v1
allow if { not input.hooks.risk.blocked }`),
		).PrepareForEval(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, err = pq.Eval(canceledCtx,
			EvalInput(map[string]any{}),
			EvalResolver(ast.MustParseRef("input.hooks"), hooks),
		)
		if err == nil {
			t.Fatal("expected cancellation error, got nil")
		}
	})
}

func TestInputEvalResolverWithStatements(t *testing.T) {
	ctx := context.Background()

	t.Run("with unrelated input field still resolves", func(t *testing.T) {
		res := &funcResolver{
			fn: func(context.Context, resolver.Input) (resolver.Result, error) {
				return resolver.Result{Value: ast.MustParseTerm(`{"foo":{"ok":true}}`).Value}, nil
			},
		}
		pq, err := New(
			Query("data.test.allow"),
			Module("test.rego", `package test
import rego.v1
helper if { input.other == 1; input.hooks.foo.ok }
allow if { helper with input.other as 1 }`),
		).PrepareForEval(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rs, err := pq.Eval(ctx,
			EvalInput(map[string]any{}),
			EvalResolver(ast.MustParseRef("input.hooks"), res),
		)
		if err != nil {
			t.Fatal(err)
		}
		if len(rs) != 1 || rs[0].Expressions[0].Value != true {
			t.Fatalf("unexpected result: %v", rs)
		}
		if res.callCount() != 1 {
			t.Fatalf("expected 1 resolver call, got %d", res.callCount())
		}
	})

	t.Run("with data override does not reject input resolver", func(t *testing.T) {
		res := &funcResolver{
			fn: func(context.Context, resolver.Input) (resolver.Result, error) {
				return resolver.Result{Value: ast.String("secret")}, nil
			},
		}
		pq, err := New(
			Query("data.test.allow"),
			Module("test.rego", `package test
import rego.v1
helper if { data.flag == true; input.http.body == "secret" }
allow if { helper with data.flag as true }`),
		).PrepareForEval(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rs, err := pq.Eval(ctx,
			EvalInput(map[string]any{"http": map[string]any{"method": "POST"}}),
			EvalResolver(ast.MustParseRef("input.http.body"), res),
		)
		if err != nil {
			t.Fatal(err)
		}
		if len(rs) != 1 || rs[0].Expressions[0].Value != true {
			t.Fatalf("unexpected result: %v", rs)
		}
	})

	t.Run("with overriding hook skips resolver", func(t *testing.T) {
		res := &funcResolver{
			fn: func(context.Context, resolver.Input) (resolver.Result, error) {
				return resolver.Result{}, errors.New("must not be called")
			},
		}
		pq, err := New(
			Query("data.test.allow"),
			Module("test.rego", `package test
import rego.v1
helper if { input.hooks.foo.ok }
allow if { helper with input.hooks.foo as {"ok": true} }`),
		).PrepareForEval(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rs, err := pq.Eval(ctx,
			EvalInput(map[string]any{}),
			EvalResolver(ast.MustParseRef("input.hooks"), res),
		)
		if err != nil {
			t.Fatal(err)
		}
		if len(rs) != 1 || rs[0].Expressions[0].Value != true {
			t.Fatalf("unexpected result: %v", rs)
		}
		if res.callCount() != 0 {
			t.Fatalf("expected 0 resolver calls, got %d", res.callCount())
		}
	})

	t.Run("with overriding whole input skips resolver", func(t *testing.T) {
		res := &funcResolver{
			fn: func(context.Context, resolver.Input) (resolver.Result, error) {
				return resolver.Result{}, errors.New("must not be called")
			},
		}
		pq, err := New(
			Query("data.test.allow"),
			Module("test.rego", `package test
import rego.v1
helper if { not input.hooks.foo.ok }
allow if { helper with input as {"user": "bob"} }`),
		).PrepareForEval(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rs, err := pq.Eval(ctx,
			EvalInput(map[string]any{}),
			EvalResolver(ast.MustParseRef("input.hooks"), res),
		)
		if err != nil {
			t.Fatal(err)
		}
		if len(rs) != 1 || rs[0].Expressions[0].Value != true {
			t.Fatalf("unexpected result: %v", rs)
		}
		if res.callCount() != 0 {
			t.Fatalf("expected 0 resolver calls, got %d", res.callCount())
		}
	})

	t.Run("with sibling field merges with resolved child", func(t *testing.T) {
		bodyRes := &funcResolver{
			fn: func(context.Context, resolver.Input) (resolver.Result, error) {
				return resolver.Result{Value: ast.String("secret")}, nil
			},
		}
		pq, err := New(
			Query("data.test.out"),
			Module("test.rego", `package test
import rego.v1
helper := input.http
out := x if { x := helper with input.http.method as "PUT" }`),
		).PrepareForEval(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rs, err := pq.Eval(ctx,
			EvalInput(map[string]any{"http": map[string]any{"method": "GET", "path": "/"}}),
			EvalResolver(ast.MustParseRef("input.http.body"), bodyRes),
		)
		if err != nil {
			t.Fatal(err)
		}
		got := rs[0].Expressions[0].Value.(map[string]any)
		if got["method"] != "PUT" || got["body"] != "secret" || got["path"] != "/" {
			t.Fatalf("unexpected merged object: %v", got)
		}
	})

	t.Run("with child field skips resolver when reading parent object", func(t *testing.T) {
		bodyRes := &funcResolver{
			fn: func(context.Context, resolver.Input) (resolver.Result, error) {
				return resolver.Result{}, errors.New("body resolver must not be called")
			},
		}
		pq, err := New(
			Query("data.test.out"),
			Module("test.rego", `package test
import rego.v1
helper := input.http
out := x if { x := helper with input.http.body as "override" }`),
		).PrepareForEval(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rs, err := pq.Eval(ctx,
			EvalInput(map[string]any{"http": map[string]any{"method": "POST", "body": ""}}),
			EvalResolver(ast.MustParseRef("input.http.body"), bodyRes),
		)
		if err != nil {
			t.Fatal(err)
		}
		got := rs[0].Expressions[0].Value.(map[string]any)
		if got["method"] != "POST" || got["body"] != "override" {
			t.Fatalf("unexpected merged object: %v", got)
		}
		if bodyRes.callCount() != 0 {
			t.Fatalf("expected 0 resolver calls, got %d", bodyRes.callCount())
		}
	})

	t.Run("with child field wins over parent resolver", func(t *testing.T) {
		httpRes := &funcResolver{
			fn: func(context.Context, resolver.Input) (resolver.Result, error) {
				return resolver.Result{Value: ast.MustParseTerm(`{"method":"POST","body":"from-resolver","headers":{"auth":"orig","x":"1"}}`).Value}, nil
			},
		}
		pq, err := New(
			Query("data.test.out"),
			Module("test.rego", `package test
import rego.v1
expected := {"method": "POST", "body": "from-resolver", "headers": {"auth": "override", "x": "1"}}
helper := {
	"parent": input.http,
	"child": input.http.headers.auth,
	"in_set": input.http in {expected},
}
out := x if { x := helper with input.http.headers.auth as "override" }`),
		).PrepareForEval(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rs, err := pq.Eval(ctx,
			EvalInput(map[string]any{"http": map[string]any{"method": "GET"}}),
			EvalResolver(ast.MustParseRef("input.http"), httpRes),
		)
		if err != nil {
			t.Fatal(err)
		}
		got := rs[0].Expressions[0].Value.(map[string]any)
		parent := got["parent"].(map[string]any)
		headers := parent["headers"].(map[string]any)
		if got["child"] != "override" || headers["auth"] != "override" || parent["method"] != "POST" || got["in_set"] != true {
			t.Fatalf("unexpected result: %v", got)
		}
	})

	t.Run("mktree returns undefined when all child resolvers return nil", func(t *testing.T) {
		nilRes := &funcResolver{
			fn: func(context.Context, resolver.Input) (resolver.Result, error) {
				return resolver.Result{Value: nil}, nil
			},
		}
		pq, err := New(
			Query("data.test.is_obj"),
			Module("test.rego", `package test
import rego.v1
default is_obj := false
is_obj if { is_object(input.http) }`),
		).PrepareForEval(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rs, err := pq.Eval(ctx,
			EvalInput(map[string]any{}),
			EvalResolver(ast.MustParseRef("input.http.body"), nilRes),
		)
		if err != nil {
			t.Fatal(err)
		}
		if len(rs) != 1 || rs[0].Expressions[0].Value != false {
			t.Fatalf("expected is_obj=false when child resolver returns nil, got %v", rs)
		}
	})

	t.Run("non-object ancestor in input is not clobbered", func(t *testing.T) {
		bodyRes := &funcResolver{
			fn: func(context.Context, resolver.Input) (resolver.Result, error) {
				return resolver.Result{}, errors.New("must not be called when ancestor is non-object")
			},
		}
		pq, err := New(
			Query("data.test.out"),
			Module("test.rego", `package test
import rego.v1
out := {
	"http": input.http,
	"has_body": object.get(input, ["http", "body"], "missing"),
}`),
		).PrepareForEval(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rs, err := pq.Eval(ctx,
			EvalInput(map[string]any{"http": "not-an-object"}),
			EvalResolver(ast.MustParseRef("input.http.body"), bodyRes),
		)
		if err != nil {
			t.Fatal(err)
		}
		got := rs[0].Expressions[0].Value.(map[string]any)
		if got["http"] != "not-an-object" {
			t.Fatalf("got http=%v, want not-an-object", got["http"])
		}
		if bodyRes.callCount() != 0 {
			t.Fatalf("expected 0 resolver calls for non-object ancestor, got %d", bodyRes.callCount())
		}

		pq2, err := New(
			Query("data.test.body"),
			Module("test.rego", `package test
body := input.http.body`),
		).PrepareForEval(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rs, err = pq2.Eval(ctx,
			EvalInput(map[string]any{"http": "not-an-object"}),
			EvalResolver(ast.MustParseRef("input.http.body"), bodyRes),
		)
		if err != nil {
			t.Fatal(err)
		}
		if len(rs) != 0 {
			t.Fatalf("expected undefined, got %v", rs)
		}
		if bodyRes.callCount() != 0 {
			t.Fatalf("expected 0 resolver calls, got %d", bodyRes.callCount())
		}

		rs, err = pq2.Eval(ctx,
			EvalInput("scalar-root"),
			EvalResolver(ast.MustParseRef("input.http.body"), bodyRes),
		)
		if err != nil {
			t.Fatal(err)
		}
		if len(rs) != 0 {
			t.Fatalf("expected undefined for scalar root input, got %v", rs)
		}
		if bodyRes.callCount() != 0 {
			t.Fatalf("expected 0 resolver calls for scalar root input, got %d", bodyRes.callCount())
		}
	})

	t.Run("with descendant on prefix resolver preserves override", func(t *testing.T) {
		hooksRes := &funcResolver{
			fn: func(context.Context, resolver.Input) (resolver.Result, error) {
				return resolver.Result{Value: ast.MustParseTerm(`{"foo":{"score":1,"ok":true}}`).Value}, nil
			},
		}
		pq, err := New(
			Query("data.test.out"),
			Module("test.rego", `package test
import rego.v1
helper := input.hooks.foo
out := x if { x := helper with input.hooks.foo.score as 99 }`),
		).PrepareForEval(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rs, err := pq.Eval(ctx,
			EvalInput(map[string]any{}),
			EvalResolver(ast.MustParseRef("input.hooks"), hooksRes),
		)
		if err != nil {
			t.Fatal(err)
		}
		got := rs[0].Expressions[0].Value.(map[string]any)
		if fmt.Sprint(got["score"]) != "99" || got["ok"] != true {
			t.Fatalf("unexpected result: %v", got)
		}
	})
}

func TestInputEvalResolverWithPartialEvaluation(t *testing.T) {
	ctx := context.Background()

	bodyRes := &funcResolver{
		fn: func(context.Context, resolver.Input) (resolver.Result, error) {
			return resolver.Result{Value: ast.String("secret")}, nil
		},
	}
	pq, err := New(
		Query("data.test.allow == true"),
		Module("test.rego", `package test
import rego.v1
allow if {
	input.http.body == "secret"
	input.row.flag == true
}`),
	).PrepareForPartial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	partials, err := pq.Partial(ctx,
		EvalInput(map[string]any{"http": map[string]any{"method": "POST"}}),
		EvalUnknowns([]string{"input.row"}),
		EvalResolver(ast.MustParseRef("input.http.body"), bodyRes),
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(partials.Queries) != 1 {
		t.Fatalf("expected 1 residual query, got %d: %v", len(partials.Queries), partials.Queries)
	}
	if bodyRes.callCount() != 1 {
		t.Fatalf("expected 1 resolver call, got %d", bodyRes.callCount())
	}

	// When the resolver's own path is declared unknown, Partial saves it without calling the resolver.
	unknownBodyRes := &funcResolver{
		fn: func(context.Context, resolver.Input) (resolver.Result, error) {
			return resolver.Result{}, errors.New("must not be called when unknown")
		},
	}
	partials, err = pq.Partial(ctx,
		EvalInput(map[string]any{"http": map[string]any{"method": "POST"}}),
		EvalUnknowns([]string{"input.row", "input.http.body"}),
		EvalResolver(ast.MustParseRef("input.http.body"), unknownBodyRes),
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(partials.Queries) != 1 {
		t.Fatalf("expected 1 residual query, got %d", len(partials.Queries))
	}
	if unknownBodyRes.callCount() != 0 {
		t.Fatalf("expected 0 resolver calls when path is unknown, got %d", unknownBodyRes.callCount())
	}
}

func TestInputEvalResolverIndexedReadOverNullBase(t *testing.T) {
	ctx := t.Context()
	pq, err := New(
		Query("data.test.first"),
		Module("test.rego", `package test
first := input.table_paths[0]
`),
	).PrepareForEval(ctx)
	if err != nil {
		t.Fatal(err)
	}

	res := &funcResolver{
		fn: func(context.Context, resolver.Input) (resolver.Result, error) {
			return resolver.Result{Value: ast.MustParseTerm(`["sales.orders", "sales.users"]`).Value}, nil
		},
	}

	rs, err := pq.Eval(ctx,
		EvalInput(map[string]any{"table_paths": nil}),
		EvalResolver(ast.MustParseRef("input.table_paths"), res),
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 || rs[0].Expressions[0].Value != "sales.orders" {
		t.Fatalf("expected sales.orders, got %v", rs)
	}
	if res.callCount() != 1 {
		t.Fatalf("expected 1 resolver call, got %d", res.callCount())
	}
}

func TestInputEvalResolverWithDescendantReplacesObject(t *testing.T) {
	ctx := t.Context()

	t.Run("leaf resolver replaced by object and empty object", func(t *testing.T) {
		pq, err := New(
			Query(`{
				"replaced": data.test.replaced,
				"emptied": data.test.emptied,
				"untouched": data.test.untouched,
			}`),
			Module("test.rego", `package test
helper := input.http.body
replaced := x if { x := helper with input.http.body.a as {"z": 3} }
emptied := x if { x := helper with input.http.body.a as {} }
untouched := helper
`),
		).PrepareForEval(ctx)
		if err != nil {
			t.Fatal(err)
		}

		shared := ast.MustParseTerm(`{"a": {"old": 1, "z": 0}, "b": 2}`).Value
		res := &funcResolver{
			fn: func(context.Context, resolver.Input) (resolver.Result, error) {
				return resolver.Result{Value: shared}, nil
			},
		}

		rs, err := pq.Eval(ctx,
			EvalInput(map[string]any{"http": map[string]any{}}),
			EvalResolver(ast.MustParseRef("input.http.body"), res),
		)
		if err != nil {
			t.Fatal(err)
		}
		got := rs[0].Expressions[0].Value.(map[string]any)
		replaced := got["replaced"].(map[string]any)
		if !reflect.DeepEqual(replaced, map[string]any{"a": map[string]any{"z": json.Number("3")}, "b": json.Number("2")}) {
			t.Fatalf("replaced leaked old keys: %#v", replaced)
		}
		emptied := got["emptied"].(map[string]any)
		if !reflect.DeepEqual(emptied, map[string]any{"a": map[string]any{}, "b": json.Number("2")}) {
			t.Fatalf("emptied did not replace with {}: %#v", emptied)
		}
		untouched := got["untouched"].(map[string]any)
		if !reflect.DeepEqual(untouched, map[string]any{"a": map[string]any{"old": json.Number("1"), "z": json.Number("0")}, "b": json.Number("2")}) {
			t.Fatalf("shared resolver object was mutated: %#v", untouched)
		}
	})

	t.Run("prefix resolver replaced by object", func(t *testing.T) {
		pq, err := New(
			Query("data.test.out"),
			Module("test.rego", `package test
helper := input.hooks
out := x if { x := helper with input.hooks.foo as {"ok": true} }
`),
		).PrepareForEval(ctx)
		if err != nil {
			t.Fatal(err)
		}

		res := &funcResolver{
			fn: func(context.Context, resolver.Input) (resolver.Result, error) {
				return resolver.Result{Value: ast.MustParseTerm(`{"foo": {"score": 1, "ok": false}}`).Value}, nil
			},
		}

		rs, err := pq.Eval(ctx,
			EvalInput(map[string]any{}),
			EvalResolver(ast.MustParseRef("input.hooks"), res),
		)
		if err != nil {
			t.Fatal(err)
		}
		got := rs[0].Expressions[0].Value.(map[string]any)
		if !reflect.DeepEqual(got, map[string]any{"foo": map[string]any{"ok": true}}) {
			t.Fatalf("expected foo replaced wholesale, got %#v", got)
		}
	})
}

func TestInputEvalResolverNonObjectReplacementAndNilFallback(t *testing.T) {
	ctx := t.Context()

	t.Run("non-object resolver value hides stale base fields", func(t *testing.T) {
		pq, err := New(
			Query("data.test.val"),
			Module("test.rego", `package test
val := input.http.body.a
`),
		).PrepareForEval(ctx)
		if err != nil {
			t.Fatal(err)
		}

		res := &funcResolver{
			fn: func(context.Context, resolver.Input) (resolver.Result, error) {
				return resolver.Result{Value: ast.String("raw-text")}, nil
			},
		}

		rs, err := pq.Eval(ctx,
			EvalInput(map[string]any{"http": map[string]any{"body": map[string]any{"a": 1}}}),
			EvalResolver(ast.MustParseRef("input.http.body"), res),
		)
		if err != nil {
			t.Fatal(err)
		}
		if len(rs) != 0 {
			t.Fatalf("expected undefined when resolver replaced object with string, got %v", rs)
		}
	})

	t.Run("nil resolver falls back to base array for both whole and indexed reads", func(t *testing.T) {
		pq, err := New(
			Query(`{"all": data.test.all, "first": data.test.first}`),
			Module("test.rego", `package test
all := input.items
first := input.items[0]
`),
		).PrepareForEval(ctx)
		if err != nil {
			t.Fatal(err)
		}

		res := &funcResolver{
			fn: func(context.Context, resolver.Input) (resolver.Result, error) {
				return resolver.Result{Value: nil}, nil
			},
		}

		rs, err := pq.Eval(ctx,
			EvalInput(map[string]any{"items": []any{"a", "b"}}),
			EvalResolver(ast.MustParseRef("input.items"), res),
		)
		if err != nil {
			t.Fatal(err)
		}
		got := rs[0].Expressions[0].Value.(map[string]any)
		if !reflect.DeepEqual(got, map[string]any{"all": []any{"a", "b"}, "first": "a"}) {
			t.Fatalf("expected fallback to base array, got %#v", got)
		}
	})

	t.Run("array resolver replaces element objects without retaining old base fields", func(t *testing.T) {
		pq, err := New(
			Query("data.test.first"),
			Module("test.rego", `package test
first := input.items[0]
`),
		).PrepareForEval(ctx)
		if err != nil {
			t.Fatal(err)
		}

		res := &funcResolver{
			fn: func(context.Context, resolver.Input) (resolver.Result, error) {
				return resolver.Result{Value: ast.MustParseTerm(`[{"new": 2}]`).Value}, nil
			},
		}

		rs, err := pq.Eval(ctx,
			EvalInput(map[string]any{"items": []any{map[string]any{"old": 1}}}),
			EvalResolver(ast.MustParseRef("input.items"), res),
		)
		if err != nil {
			t.Fatal(err)
		}
		got := rs[0].Expressions[0].Value.(map[string]any)
		if !reflect.DeepEqual(got, map[string]any{"new": json.Number("2")}) {
			t.Fatalf("expected old array element fields to be dropped, got %#v", got)
		}
	})
}
