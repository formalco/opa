// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

package rego_test

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

type mapResolver struct {
	mu      sync.Mutex
	values  map[string]ast.Value
	errs    map[string]error
	keysErr error
	calls   map[string]int
}

func (m *mapResolver) Get(key string) (ast.Value, bool, error) {
	m.mu.Lock()
	if m.calls == nil {
		m.calls = map[string]int{}
	}
	m.calls[key]++
	err := m.errs[key]
	val, ok := m.values[key]
	m.mu.Unlock()
	if err != nil {
		return nil, false, err
	}
	return val, ok, nil
}

func (m *mapResolver) Keys() ([]string, error) {
	m.mu.Lock()
	err := m.keysErr
	keys := slices.Collect(maps.Keys(m.values))
	m.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return keys, nil
}

func (m *mapResolver) callCount(key string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls[key]
}

func evalLazyPolicy(t *testing.T, module string, input ast.Value) (rego.ResultSet, error) {
	t.Helper()
	pq, err := rego.New(
		rego.Query("data.test.allow"),
		rego.Module("test.rego", module),
	).PrepareForEval(context.Background())
	if err != nil {
		t.Fatalf("PrepareForEval failed: %v", err)
	}
	return pq.Eval(context.Background(), rego.EvalParsedInput(input))
}

func TestLazyObjectSkipsUnreachedGuardsAndElse(t *testing.T) {
	hooks := &mapResolver{
		values: map[string]ast.Value{
			"risk": ast.MustInterfaceToValue(map[string]any{"ok": true}),
		},
	}
	input := ast.NewLazyObject(&mapResolver{
		values: map[string]ast.Value{
			"admin": ast.Boolean(true),
			"hooks": ast.NewLazyObject(hooks),
		},
	})

	module := `package test
import rego.v1

allow if { input.admin }
else if { input.hooks.risk.ok }
`
	rs, err := evalLazyPolicy(t, module, input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rs) != 1 || rs[0].Expressions[0].Value != true {
		t.Fatalf("expected allow=true, got %v", rs)
	}
	if hooks.callCount("risk") != 0 {
		t.Fatalf("expected unreached hook not to execute, got %d calls", hooks.callCount("risk"))
	}
}

func TestLazyObjectDynamicKeyAliasingAndObjectGet(t *testing.T) {
	hooks := &mapResolver{
		values: map[string]ast.Value{
			"resolve_node": ast.MustInterfaceToValue(map[string]any{"score": 9}),
			"unused":       ast.MustInterfaceToValue(map[string]any{"score": 1}),
		},
	}
	input := ast.NewLazyObject(&mapResolver{
		values: map[string]ast.Value{
			"name":  ast.String("resolve_node"),
			"hooks": ast.NewLazyObject(hooks),
		},
	})

	module := `package test
import rego.v1

allow if {
	x := input
	x.hooks[input.name].score > 5
	object.get(input.hooks, "resolve_node", {}).score == 9
}
`
	rs, err := evalLazyPolicy(t, module, input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rs) != 1 || rs[0].Expressions[0].Value != true {
		t.Fatalf("expected allow=true, got %v", rs)
	}
	if hooks.callCount("resolve_node") != 1 {
		t.Fatalf("expected resolve_node to resolve once, got %d", hooks.callCount("resolve_node"))
	}
	if hooks.callCount("unused") != 0 {
		t.Fatalf("expected unused not to resolve, got %d", hooks.callCount("unused"))
	}
}

func TestLazyObjectWithOverrideDoesNotResolveOrLeak(t *testing.T) {
	hooks := &mapResolver{
		values: map[string]ast.Value{
			"risk": ast.MustInterfaceToValue(map[string]any{"score": 1}),
		},
	}
	hooksObj := ast.NewLazyObject(hooks)
	input := ast.NewLazyObject(&mapResolver{
		values: map[string]ast.Value{
			"hooks": hooksObj,
		},
	})

	module := `package test
import rego.v1

high_risk if { input.hooks.risk.score > 5 }

allow if {
	high_risk with input.hooks.risk as {"score": 10}
	not high_risk
}
`
	rs, err := evalLazyPolicy(t, module, input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rs) != 1 || rs[0].Expressions[0].Value != true {
		t.Fatalf("expected allow=true (override active inside with, unmutated after), got %v", rs)
	}
	if hooks.callCount("risk") != 1 {
		t.Fatalf("expected risk resolved once (only after with exited), got %d", hooks.callCount("risk"))
	}
}

func TestLazyObjectNegatedMissingAndNegatedError(t *testing.T) {
	t.Run("missing key is undefined", func(t *testing.T) {
		hooks := &mapResolver{values: map[string]ast.Value{}}
		input := ast.NewLazyObject(&mapResolver{
			values: map[string]ast.Value{"hooks": ast.NewLazyObject(hooks)},
		})
		rs, err := evalLazyPolicy(t, `package test
import rego.v1
allow if { not input.hooks.missing.ok }
`, input)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(rs) != 1 || rs[0].Expressions[0].Value != true {
			t.Fatalf("expected allow=true for missing key, got %v", rs)
		}
	})

	t.Run("resolver error halts even on final negated expression", func(t *testing.T) {
		want := errors.New("hook timeout")
		hooks := &mapResolver{errs: map[string]error{"risk": want}}
		input := ast.NewLazyObject(&mapResolver{
			values: map[string]ast.Value{"hooks": ast.NewLazyObject(hooks)},
		})
		_, err := evalLazyPolicy(t, `package test
import rego.v1
allow if { not input.hooks.risk.ok }
`, input)
		if !errors.Is(err, want) {
			t.Fatalf("expected error %v, got %v", want, err)
		}
	})
}

func TestLazyObjectPartialSkipsUnknownSubtree(t *testing.T) {
	hooks := &mapResolver{
		errs: map[string]error{"risk": errors.New("must not resolve during partial")},
	}
	input := ast.NewLazyObject(&mapResolver{
		values: map[string]ast.Value{
			"env":   ast.String("prod"),
			"hooks": ast.NewLazyObject(hooks),
		},
	})

	pq, err := rego.New(
		rego.Query("data.test.allow"),
		rego.Module("test.rego", `package test
import rego.v1
allow if {
	input.env == "prod"
	input.hooks.risk.ok
}
`),
		rego.Unknowns([]string{"input.hooks"}),
		rego.ParsedInput(input),
	).Partial(context.Background())
	if err != nil {
		t.Fatalf("Partial failed: %v", err)
	}
	if len(pq.Queries) == 0 {
		t.Fatal("expected residual query")
	}
	if hooks.callCount("risk") != 0 {
		t.Fatalf("expected 0 hook calls during Partial, got %d", hooks.callCount("risk"))
	}
}

func TestLazyObjectMembershipIndexingDoesNotForceUnreachedKeys(t *testing.T) {
	hooks := &mapResolver{
		values: map[string]ast.Value{
			"a": ast.String("match"),
			"b": ast.String("ignored"),
		},
		errs: map[string]error{
			"b": errors.New("must not resolve b"),
		},
	}
	input := ast.NewLazyObject(&mapResolver{
		values: map[string]ast.Value{
			"admin": ast.Boolean(true),
			"hooks": ast.NewLazyObject(hooks),
		},
	})

	rs, err := evalLazyPolicy(t, `package test
import rego.v1

allow if { input.admin }
else if { "match" in input.hooks }
`, input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rs) != 1 || rs[0].Expressions[0].Value != true {
		t.Fatalf("expected allow=true, got %v", rs)
	}
	if hooks.callCount("a") != 0 || hooks.callCount("b") != 0 {
		t.Fatalf("expected 0 hook calls, got a=%d b=%d", hooks.callCount("a"), hooks.callCount("b"))
	}
}

func TestLazyObjectJSONFilterDescendsIntoNestedLazyObject(t *testing.T) {
	hooks := &mapResolver{
		values: map[string]ast.Value{
			"risk":   ast.MustInterfaceToValue(map[string]any{"score": 7}),
			"unused": ast.MustInterfaceToValue(map[string]any{"score": 1}),
		},
	}
	input := ast.NewLazyObject(&mapResolver{
		values: map[string]ast.Value{
			"hooks": ast.NewLazyObject(hooks),
		},
	})

	pq, err := rego.New(
		rego.Query(`json.filter(input, ["hooks/risk/score"])`),
	).PrepareForEval(context.Background())
	if err != nil {
		t.Fatalf("PrepareForEval failed: %v", err)
	}
	rs, err := pq.Eval(context.Background(), rego.EvalParsedInput(input))
	if err != nil {
		t.Fatalf("Eval failed: %v", err)
	}
	if len(rs) != 1 {
		t.Fatalf("expected 1 result, got %v", rs)
	}
	if hooks.callCount("risk") != 1 || hooks.callCount("unused") != 0 {
		t.Fatalf("expected only risk to resolve, got risk=%d unused=%d", hooks.callCount("risk"), hooks.callCount("unused"))
	}
}

func TestLazyObjectDynamicPartialDoesNotResolveUnknownKey(t *testing.T) {
	inputResolver := &mapResolver{
		values: map[string]ast.Value{
			"env": ast.String("prod"),
		},
		errs: map[string]error{
			"hooks": errors.New("must not resolve unknown hooks during dynamic partial"),
		},
	}
	input := ast.NewLazyObject(inputResolver)

	pq, err := rego.New(
		rego.Query("data.test.allow"),
		rego.Module("test.rego", `package test
import rego.v1
allow if {
	some k
	input[k].risk.ok
}
`),
		rego.Unknowns([]string{"input.hooks"}),
		rego.ParsedInput(input),
	).Partial(context.Background())
	if err != nil {
		t.Fatalf("Partial failed: %v", err)
	}
	if len(pq.Queries) == 0 {
		t.Fatal("expected residual query for unknown input.hooks")
	}
	if inputResolver.callCount("hooks") != 0 {
		t.Fatalf("expected 0 calls to unknown hooks key, got %d", inputResolver.callCount("hooks"))
	}
}
