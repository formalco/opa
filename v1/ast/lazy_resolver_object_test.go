// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

package ast_test

import (
	"errors"
	"maps"
	"slices"
	"sync"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
)

type stubObjectResolver struct {
	mu       sync.Mutex
	values   map[string]ast.Value
	errs     map[string]error
	keysErr  error
	getCalls map[string]int
	keyCalls int
}

func (s *stubObjectResolver) Get(key string) (ast.Value, bool, error) {
	s.mu.Lock()
	if s.getCalls == nil {
		s.getCalls = map[string]int{}
	}
	s.getCalls[key]++
	err := s.errs[key]
	val, ok := s.values[key]
	s.mu.Unlock()
	if err != nil {
		return nil, false, err
	}
	return val, ok, nil
}

func (s *stubObjectResolver) Keys() ([]string, error) {
	s.mu.Lock()
	s.keyCalls++
	err := s.keysErr
	keys := slices.Collect(maps.Keys(s.values))
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return keys, nil
}

func (s *stubObjectResolver) calls(key string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.getCalls[key]
}

func TestNewLazyObjectOnDemandAndMemoization(t *testing.T) {
	r := &stubObjectResolver{
		values: map[string]ast.Value{
			"a": ast.MustInterfaceToValue(map[string]any{"x": 1}),
			"b": ast.String("never-read"),
		},
	}
	obj := ast.NewLazyObject(r)

	got := obj.Get(ast.StringTerm("a"))
	if got == nil {
		t.Fatal("expected value for key a")
	}
	if obj.Get(ast.StringTerm("a")) == nil {
		t.Fatal("expected memoized value for key a")
	}
	if obj.Get(ast.StringTerm("missing")) != nil {
		t.Fatal("expected nil for missing key")
	}
	if obj.Get(ast.StringTerm("missing")) != nil {
		t.Fatal("expected memoized nil for missing key")
	}

	if got := r.calls("a"); got != 1 {
		t.Fatalf("expected 1 Get call for a, got %d", got)
	}
	if got := r.calls("missing"); got != 1 {
		t.Fatalf("expected 1 Get call for missing, got %d", got)
	}
	if got := r.calls("b"); got != 0 {
		t.Fatalf("expected 0 Get calls for b, got %d", got)
	}
	if r.keyCalls != 0 {
		t.Fatalf("expected 0 Keys calls, got %d", r.keyCalls)
	}
}

func TestNewLazyObjectCopyAndInsertIsolation(t *testing.T) {
	r := &stubObjectResolver{
		values: map[string]ast.Value{
			"a": ast.String("from-resolver"),
			"b": ast.String("b-val"),
		},
	}
	orig := ast.NewLazyObject(r)
	cpy := orig.Copy()
	cpy.Insert(ast.StringTerm("a"), ast.StringTerm("overridden"))

	if got := cpy.Get(ast.StringTerm("a")); !got.Equal(ast.StringTerm("overridden")) {
		t.Fatalf("expected overridden value on copy, got %v", got)
	}
	if got := r.calls("a"); got != 0 {
		t.Fatalf("expected override not to invoke resolver, got %d calls", got)
	}
	if got := orig.Get(ast.StringTerm("a")); !got.Equal(ast.StringTerm("from-resolver")) {
		t.Fatalf("expected original to resolve unmutated value, got %v", got)
	}
	if got := r.calls("b"); got != 0 {
		t.Fatalf("expected b not to be resolved, got %d calls", got)
	}
}

func TestNewLazyObjectEqualCompareJSONAndTypeName(t *testing.T) {
	r := &stubObjectResolver{
		values: map[string]ast.Value{
			"a": ast.IntNumberTerm(1).Value,
			"b": ast.String("two"),
		},
	}
	lazy := ast.NewLazyObject(r)
	strict := ast.NewObject(
		[2]*ast.Term{ast.StringTerm("a"), ast.IntNumberTerm(1)},
		[2]*ast.Term{ast.StringTerm("b"), ast.StringTerm("two")},
	)

	if ast.TypeName(lazy) != "object" {
		t.Fatalf("expected TypeName object, got %q", ast.TypeName(lazy))
	}
	if !ast.ValueEqual(strict, lazy) || !ast.ValueEqual(lazy, strict) {
		t.Fatal("expected lazy and strict objects to be equal")
	}
	if ast.Compare(strict, lazy) != 0 || ast.Compare(lazy, strict) != 0 {
		t.Fatal("expected lazy and strict objects to compare equal")
	}
	if strict.Compare(lazy) != 0 || lazy.Compare(strict) != 0 || lazy.Compare(ast.NewLazyObject(r)) != 0 {
		t.Fatal("expected direct Object.Compare with lazy right operand to succeed")
	}
	raw, err := ast.JSON(lazy)
	if err != nil {
		t.Fatalf("unexpected JSON error: %v", err)
	}
	m, ok := raw.(map[string]any)
	if !ok || m["b"] != "two" {
		t.Fatalf("unexpected JSON output: %#v", raw)
	}
}

func TestNewLazyObjectUntilShortCircuits(t *testing.T) {
	r := &stubObjectResolver{
		values: map[string]ast.Value{
			"a": ast.IntNumberTerm(1).Value,
			"b": ast.IntNumberTerm(2).Value,
		},
	}
	obj := ast.NewLazyObject(r)
	stopped := obj.Until(func(k, _ *ast.Term) bool {
		return k.Equal(ast.StringTerm("a"))
	})
	if !stopped {
		t.Fatal("expected Until to return true")
	}
	if r.calls("a") != 1 || r.calls("b") != 0 {
		t.Fatalf("expected Until to short-circuit after a: calls(a)=%d calls(b)=%d", r.calls("a"), r.calls("b"))
	}
}

func TestNewLazyObjectRecordsResolverError(t *testing.T) {
	want := errors.New("boom")
	r := &stubObjectResolver{
		errs: map[string]error{"bad": want},
	}
	obj := ast.NewLazyObject(r)
	cp := obj.Copy()

	if got := cp.Get(ast.StringTerm("bad")); got != nil {
		t.Fatalf("expected nil on resolver error, got %v", got)
	}
	if err := ast.ResolverError(obj); !errors.Is(err, want) {
		t.Fatalf("expected ResolverError %v, got %v", want, err)
	}
	if err := ast.LazyObjectError(obj); !errors.Is(err, want) {
		t.Fatalf("expected LazyObjectError %v, got %v", want, err)
	}
}

func TestNewLazyObjectConcurrentGet(t *testing.T) {
	r := &stubObjectResolver{
		values: map[string]ast.Value{
			"a": ast.String("alpha"),
			"b": ast.String("beta"),
		},
	}
	obj := ast.NewLazyObject(r)

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				if got := obj.Get(ast.StringTerm("a")); !got.Equal(ast.StringTerm("alpha")) {
					t.Errorf("unexpected a: %v", got)
				}
				if got := obj.Get(ast.StringTerm("b")); !got.Equal(ast.StringTerm("beta")) {
					t.Errorf("unexpected b: %v", got)
				}
			}
		}()
	}
	wg.Wait()
}
