// Copyright 2020 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

package topdown

import (
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/metrics"
	"github.com/open-policy-agent/opa/v1/resolver"
)

type resolverTrie struct {
	r        resolver.Resolver
	children map[ast.Value]*resolverTrie
}

func newResolverTrie() *resolverTrie {
	return &resolverTrie{children: map[ast.Value]*resolverTrie{}}
}

func (t *resolverTrie) Put(ref ast.Ref, r resolver.Resolver) {
	node := t
	for _, t := range ref {
		child, ok := node.children[t.Value]
		if !ok {
			child = &resolverTrie{children: map[ast.Value]*resolverTrie{}}
			node.children[t.Value] = child
		}
		node = child
	}
	node.r = r
}

// Matches reports whether any resolver is mounted along ref or in the subtree
// rooted at ref.
func (t *resolverTrie) Matches(ref ast.Ref) bool {
	if t == nil {
		return false
	}
	node := t
	for _, term := range ref {
		child, ok := node.children[term.Value]
		if !ok {
			return false
		}
		node = child
		if node.r != nil {
			return true
		}
	}
	return node.hasResolver()
}

func (t *resolverTrie) hasResolver() bool {
	if t.r != nil {
		return true
	}
	for _, child := range t.children {
		if child.hasResolver() {
			return true
		}
	}
	return false
}

func (t *resolverTrie) evalResolver(e *eval, isInput bool, in resolver.Input) (ast.Value, error) {
	if e.traceEnabled {
		// avoid leaking pointer if trace is disabled
		cpy := in.Ref
		e.traceWasm(e.query[e.index], &cpy)
	}
	if !isInput && e.data != nil {
		return nil, errInScopeWithStmt
	}
	result, err := t.r.Eval(e.ctx, in)
	if err != nil {
		return nil, err
	}
	return result.Value, nil
}

func (t *resolverTrie) Resolve(e *eval, ref ast.Ref) (ast.Value, error) {
	val, _, err := t.resolve(e, ref)
	return val, err
}

// resolve looks up ref against the resolver trie. When a mounted ancestor
// resolver returns a non-nil, non-object value (such as a scalar or array),
// replaceBase is true so callers do not fall back to or merge stale base input.
func (t *resolverTrie) resolve(e *eval, ref ast.Ref) (ast.Value, bool, error) {
	e.metrics.Timer(metrics.RegoExternalResolve).Start()
	defer e.metrics.Timer(metrics.RegoExternalResolve).Stop()

	if t == nil {
		return nil, false, nil
	}
	isInput := len(ref) > 0 && ref[0].Equal(ast.InputRootDocument)
	node := t
	for i, t := range ref {
		child, ok := node.children[t.Value]
		if !ok {
			return nil, false, nil
		}
		node = child
		if node.r != nil {
			inRef := ref[:i+1]
			if isInput {
				inRef = ref
			}
			val, err := node.evalResolver(e, isInput, resolver.Input{
				Ref:     inRef,
				Input:   e.input,
				Metrics: e.metrics,
			})
			if err != nil || val == nil {
				return nil, false, err
			}
			_, isObj := val.(ast.Object)
			found, err := val.Find(ref[i+1:])
			if err != nil {
				return nil, !isObj, nil
			}
			return found, !isObj, nil
		}
	}
	val, err := node.mktree(e, resolver.Input{
		Ref:     ref,
		Input:   e.input,
		Metrics: e.metrics,
	})
	return val, false, err
}

func (t *resolverTrie) mktree(e *eval, in resolver.Input) (ast.Value, error) {
	isInput := len(in.Ref) > 0 && in.Ref[0].Equal(ast.InputRootDocument)
	if isInput && (e.targetStack.Prefixed(in.Ref) || (e.partial() && e.saveSet.Covers(in.Ref))) {
		return nil, nil
	}
	if t.r != nil {
		return t.evalResolver(e, isInput, in)
	}
	if isInput && e.input != nil {
		if existing, err := e.input.Value.Find(in.Ref[1:]); err == nil {
			if _, ok := existing.(ast.Object); !ok {
				return nil, nil
			}
		}
	}
	obj := ast.NewObjectWithCapacity(len(t.children))
	for k, child := range t.children {
		childRef := append(in.Ref[:len(in.Ref):len(in.Ref)], ast.NewTerm(k))
		v, err := child.mktree(e, resolver.Input{Ref: childRef, Input: in.Input, Metrics: in.Metrics})
		if err != nil {
			return nil, err
		}
		if v != nil {
			obj.Insert(ast.NewTerm(k), ast.NewTerm(v))
		}
	}
	if isInput && obj.Len() == 0 {
		return nil, nil
	}
	return obj, nil
}

var errInScopeWithStmt = &Error{
	Code:    InternalErr,
	Message: "wasm cannot be executed when 'with' statements are in-scope",
}
