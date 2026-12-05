// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

package ast

import (
	"maps"
	"slices"
	"sync"
)

// ObjectResolver resolves keys of a lazy Object on demand.
//
// Get returns (value, true, nil) when key is present, (nil, false, nil) when
// key is absent, or a non-nil error if resolution fails. Keys returns all keys
// known to the resolver when the object must be enumerated (for example, count,
// iteration, equality, or formatting).
type ObjectResolver interface {
	Get(key string) (Value, bool, error)
	Keys() ([]string, error)
}

// NewLazyObject returns a lazy Object backed by r. Keys are resolved on demand
// via r.Get and memoized per object. Copy and string-key Insert preserve
// laziness without resolving unrelated keys. If r.Get or r.Keys returns an
// error, the first error is recorded on the object (and any copies made via
// Copy) and can be retrieved via LazyObjectError or ResolverError.
func NewLazyObject(r ObjectResolver) Object {
	if r == nil {
		return NewObject()
	}
	return &resolverObj{resolver: r, errState: &lazyErrState{}}
}

type lazyErrState struct {
	mu  sync.Mutex
	err error
}

func (s *lazyErrState) record(err error) {
	if s == nil || err == nil {
		return
	}
	s.mu.Lock()
	if s.err == nil {
		s.err = err
	}
	s.mu.Unlock()
}

func (s *lazyErrState) load() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	err := s.err
	s.mu.Unlock()
	return err
}

type resolverObj struct {
	mu        sync.Mutex
	resolver  ObjectResolver
	errState  *lazyErrState
	strict    Object
	overrides map[string]*Term
	cache     map[string]*Term
}

// ResolverError returns the first ObjectResolver error recorded directly on v
// if v is a lazy Object created by NewLazyObject, or nil otherwise.
func ResolverError(v Value) error {
	if ro, ok := v.(*resolverObj); ok {
		return ro.errState.load()
	}
	return nil
}

// LazyObjectError walks v without resolving any unresolved lazy keys and
// returns the first ObjectResolver error recorded on v or any nested value.
func LazyObjectError(v Value) error {
	switch x := v.(type) {
	case *resolverObj:
		if err := x.errState.load(); err != nil {
			return err
		}
		x.mu.Lock()
		strict := x.strict
		var vals []*Term
		if strict == nil {
			vals = make([]*Term, 0, len(x.overrides)+len(x.cache))
			for _, t := range x.overrides {
				if t != nil {
					vals = append(vals, t)
				}
			}
			for _, t := range x.cache {
				if t != nil {
					vals = append(vals, t)
				}
			}
		}
		x.mu.Unlock()
		if strict != nil {
			return LazyObjectError(strict)
		}
		for _, t := range vals {
			if err := LazyObjectError(t.Value); err != nil {
				return err
			}
		}
	case *object:
		var found error
		x.Until(func(_, val *Term) bool {
			if val != nil {
				if err := LazyObjectError(val.Value); err != nil {
					found = err
					return true
				}
			}
			return false
		})
		return found
	case *Array:
		for i := range x.Len() {
			if elem := x.Elem(i); elem != nil {
				if err := LazyObjectError(elem.Value); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (ro *resolverObj) force() Object {
	ro.mu.Lock()
	if ro.strict != nil {
		s := ro.strict
		ro.mu.Unlock()
		return s
	}
	ro.mu.Unlock()

	keys := ro.Keys()
	pairs := make([][2]*Term, 0, len(keys))
	for _, k := range keys {
		if v := ro.Get(k); v != nil {
			pairs = append(pairs, [2]*Term{k, v})
		}
	}
	obj := NewObject(pairs...)

	ro.mu.Lock()
	if ro.strict == nil {
		ro.strict = obj
	}
	s := ro.strict
	ro.mu.Unlock()
	return s
}

func (ro *resolverObj) Compare(other Value) int {
	if c := valueTypeCompare(ro, other); c != 0 {
		return c
	}
	return ro.force().Compare(other)
}

func (ro *resolverObj) Copy() Object {
	ro.mu.Lock()
	defer ro.mu.Unlock()

	if ro.strict != nil {
		return ro.strict.Copy()
	}
	return &resolverObj{
		resolver:  ro.resolver,
		errState:  ro.errState,
		overrides: maps.Clone(ro.overrides),
		cache:     maps.Clone(ro.cache),
	}
}

func (ro *resolverObj) Diff(other Object) Object {
	return ro.force().Diff(other)
}

func (ro *resolverObj) Intersect(other Object) [][3]*Term {
	return ro.force().Intersect(other)
}

func (ro *resolverObj) Iter(f func(*Term, *Term) error) error {
	keys := ro.Keys()
	if err := ro.errState.load(); err != nil {
		return err
	}
	for _, k := range keys {
		v := ro.Get(k)
		if err := ro.errState.load(); err != nil {
			return err
		}
		if v == nil {
			continue
		}
		if err := f(k, v); err != nil {
			return err
		}
	}
	return nil
}

func (ro *resolverObj) Until(f func(*Term, *Term) bool) bool {
	for _, k := range ro.Keys() {
		v := ro.Get(k)
		if v == nil {
			continue
		}
		if f(k, v) {
			return true
		}
	}
	return false
}

func (ro *resolverObj) Foreach(f func(*Term, *Term)) {
	for _, k := range ro.Keys() {
		if v := ro.Get(k); v != nil {
			f(k, v)
		}
	}
}

func (ro *resolverObj) Filter(filter Object) (Object, error) {
	v, err := filterObject(ro, filter)
	if err != nil {
		return nil, err
	}
	return v.(Object), nil
}

func (ro *resolverObj) Map(f func(*Term, *Term) (*Term, *Term, error)) (Object, error) {
	return ro.force().Map(f)
}

func (ro *resolverObj) Merge(other Object) (Object, bool) {
	return ro.force().Merge(other)
}

func (ro *resolverObj) MergeWith(other Object, conflictResolver func(v1, v2 *Term) (*Term, bool)) (Object, bool) {
	return ro.force().MergeWith(other, conflictResolver)
}

func (ro *resolverObj) Len() int {
	ro.mu.Lock()
	if ro.strict != nil {
		n := ro.strict.Len()
		ro.mu.Unlock()
		return n
	}
	ro.mu.Unlock()
	return len(ro.Keys())
}

func (ro *resolverObj) String() string {
	return ro.force().String()
}

func (ro *resolverObj) StringLength() int {
	return ro.force().StringLength()
}

func (ro *resolverObj) AppendText(buf []byte) ([]byte, error) {
	return append(buf, ro.force().String()...), nil
}

func (*resolverObj) get(*Term) *objectElem {
	return nil
}

func (ro *resolverObj) Get(k *Term) *Term {
	ro.mu.Lock()
	if ro.strict != nil {
		s := ro.strict
		ro.mu.Unlock()
		return s.Get(k)
	}
	s, ok := k.Value.(String)
	if !ok {
		ro.mu.Unlock()
		return nil
	}
	key := string(s)
	if v, ok := ro.overrides[key]; ok {
		ro.mu.Unlock()
		return v
	}
	if v, ok := ro.cache[key]; ok {
		ro.mu.Unlock()
		return v
	}
	ro.mu.Unlock()

	val, found, err := ro.resolver.Get(key)
	if err != nil {
		ro.errState.record(err)
		return nil
	}

	var term *Term
	if found && val != nil {
		term = NewTerm(val)
	}

	ro.mu.Lock()
	defer ro.mu.Unlock()
	if ro.strict != nil {
		return ro.strict.Get(k)
	}
	if v, ok := ro.overrides[key]; ok {
		return v
	}
	if ro.cache == nil {
		ro.cache = map[string]*Term{}
	}
	ro.cache[key] = term
	return term
}

func (ro *resolverObj) Insert(k, v *Term) {
	ro.mu.Lock()
	if ro.strict != nil {
		s := ro.strict
		ro.mu.Unlock()
		s.Insert(k, v)
		return
	}
	if s, ok := k.Value.(String); ok {
		if ro.overrides == nil {
			ro.overrides = map[string]*Term{}
		}
		ro.overrides[string(s)] = v
		ro.mu.Unlock()
		return
	}
	ro.mu.Unlock()

	ro.force().Insert(k, v)
}

func (ro *resolverObj) IsGround() bool {
	ro.mu.Lock()
	defer ro.mu.Unlock()
	if ro.strict != nil {
		return ro.strict.IsGround()
	}
	for _, v := range ro.overrides {
		if v != nil && !v.IsGround() {
			return false
		}
	}
	return true
}

func (ro *resolverObj) Hash() int {
	return ro.force().Hash()
}

func (ro *resolverObj) Keys() []*Term {
	ro.mu.Lock()
	if ro.strict != nil {
		s := ro.strict
		ro.mu.Unlock()
		return s.Keys()
	}
	overrideKeys := make([]string, 0, len(ro.overrides))
	for k := range ro.overrides {
		overrideKeys = append(overrideKeys, k)
	}
	ro.mu.Unlock()

	resolvedKeys, err := ro.resolver.Keys()
	if err != nil {
		ro.errState.record(err)
		return nil
	}

	seen := make(map[string]struct{}, len(resolvedKeys)+len(overrideKeys))
	terms := make([]*Term, 0, len(resolvedKeys)+len(overrideKeys))
	for _, k := range resolvedKeys {
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		terms = append(terms, InternedTerm(k))
	}
	for _, k := range overrideKeys {
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		terms = append(terms, InternedTerm(k))
	}
	slices.SortFunc(terms, TermValueCompare)
	return terms
}

func (ro *resolverObj) KeysIterator() ObjectKeysIterator {
	return &lazyObjKeysIterator{keys: ro.Keys()}
}

func (ro *resolverObj) Find(path Ref) (Value, error) {
	if len(path) == 0 {
		return ro, nil
	}
	term := ro.Get(path[0])
	if term == nil {
		return nil, errFindNotFound
	}
	return term.Value.Find(path[1:])
}

// FindResolved resolves path in v without invoking any unresolved
// ObjectResolver. If traversing path encounters a lazy Object key that has not
// yet been resolved (or overridden), FindResolved returns UnknownValueErr so
// speculative callers such as the rule indexer do not trigger lazy resolution
// on unreached branches.
func FindResolved(v Value, path Ref) (Value, error) {
	cur := v
	for i, elem := range path {
		if cur == nil {
			return nil, errFindNotFound
		}
		ro, ok := cur.(*resolverObj)
		if !ok {
			if i == len(path)-1 {
				return cur.Find(path[i:])
			}
			next, err := cur.Find(path[i : i+1])
			if err != nil {
				return nil, err
			}
			cur = next
			continue
		}
		term, resolved := ro.getResolved(elem)
		if !resolved {
			return nil, UnknownValueErr{}
		}
		if term == nil {
			return nil, errFindNotFound
		}
		cur = term.Value
	}
	if _, ok := cur.(*resolverObj); ok {
		return nil, UnknownValueErr{}
	}
	return cur, nil
}

func (ro *resolverObj) getResolved(k *Term) (*Term, bool) {
	ro.mu.Lock()
	defer ro.mu.Unlock()

	if ro.strict != nil {
		return ro.strict.Get(k), true
	}
	s, ok := k.Value.(String)
	if !ok {
		return nil, true
	}
	key := string(s)
	if v, ok := ro.overrides[key]; ok {
		return v, true
	}
	if v, ok := ro.cache[key]; ok {
		return v, true
	}
	return nil, false
}
