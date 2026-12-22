// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

package ast

import (
	"encoding/json"
	"sync/atomic"
	"testing"
)

func makeWatchedCol(read *atomic.Bool) Object {
	col := NewObject(
		[2]*Term{StringTerm("name"), StringTerm("email")},
		[2]*Term{StringTerm("data_label"), StringTerm("email_address")},
		[2]*Term{StringTerm("value"), StringTerm("alice@example.com")},
	)
	return WatchObjectKey(col, "value", read)
}

func TestWatchObjectKey_MetadataLookupDoesNotMarkRead(t *testing.T) {
	var read atomic.Bool
	w := makeWatchedCol(&read)

	if got := w.Get(StringTerm("data_label")); !got.Equal(StringTerm("email_address")) {
		t.Fatalf("expected email_address, got %v", got)
	}
	if v, err := w.Find(Ref{StringTerm("name")}); err != nil || !ValueEqual(v, String("email")) {
		t.Fatalf("expected email, got %v (err=%v)", v, err)
	}
	if w.Len() != 3 {
		t.Fatalf("expected len 3, got %d", w.Len())
	}
	if read.Load() {
		t.Fatal("metadata-only lookup must not mark watched key as read")
	}

	// Constructing an array or outer object containing the watched object must
	// not mark the watched key as read.
	action := NewObject(
		[2]*Term{StringTerm("action"), StringTerm("mask")},
		[2]*Term{StringTerm("columns"), NewTerm(NewArray(NewTerm(w)))},
	)
	if action.Len() != 2 {
		t.Fatalf("unexpected action len %d", action.Len())
	}
	if read.Load() {
		t.Fatal("wrapping watched object inside array/object must not mark read")
	}
}

func TestWatchObjectKey_WatchedKeyLookupMarksRead(t *testing.T) {
	var read atomic.Bool
	w := makeWatchedCol(&read)

	got := w.Get(StringTerm("value"))
	if !got.Equal(StringTerm("alice@example.com")) {
		t.Fatalf("expected alice@example.com, got %v", got)
	}
	if !read.Load() {
		t.Fatal("Get on watched key must mark read")
	}

	read.Store(false)
	if _, err := w.Find(Ref{StringTerm("value")}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !read.Load() {
		t.Fatal("Find on watched key must mark read")
	}
}

func TestWatchObjectKey_WholeObjectOperationsMarkRead(t *testing.T) {
	cases := []struct {
		name string
		fn   func(w Object)
	}{
		{"Iter", func(w Object) { _ = w.Iter(func(_, _ *Term) error { return nil }) }},
		{"Foreach", func(w Object) { w.Foreach(func(_, _ *Term) {}) }},
		{"Until", func(w Object) { w.Until(func(_, _ *Term) bool { return true }) }},
		{"Copy", func(w Object) { _ = w.Copy() }},
		{"String", func(w Object) { _ = w.String() }},
		{"MarshalJSON", func(w Object) { _, _ = json.Marshal(w) }},
		{"JSON", func(w Object) { _, _ = JSON(w) }},
		{"Compare", func(w Object) { _ = w.Compare(NewObject()) }},
		{"CompareReverse", func(w Object) { _ = NewObject().Compare(w) }},
		{"Equal", func(w Object) { _ = ValueEqual(w, NewObject()) }},
		{"EqualReverse", func(w Object) { _ = ValueEqual(NewObject(), w) }},
		{"Filter", func(w Object) { _, _ = w.Filter(NewObject([2]*Term{StringTerm("name"), NullTerm()})) }},
		{"FilterNested", func(w Object) {
			outer := NewObject([2]*Term{StringTerm("col"), NewTerm(w)})
			_, _ = outer.Filter(NewObject([2]*Term{StringTerm("col"), NewTerm(NewObject([2]*Term{StringTerm("name"), NullTerm()}))}))
		}},
		{"SetAddDirect", func(w Object) { NewSet(NewTerm(w)) }},
		{"SetAddNestedInArray", func(w Object) { NewSet(NewTerm(NewArray(NewTerm(w)))) }},
		{"SetAddNestedInObject", func(w Object) {
			outer := NewObject([2]*Term{StringTerm("columns"), NewTerm(NewArray(NewTerm(w)))})
			NewSet(NewTerm(outer))
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var read atomic.Bool
			w := makeWatchedCol(&read)
			tc.fn(w)
			if !read.Load() {
				t.Fatalf("%s must mark watched key as read", tc.name)
			}
		})
	}
}

func TestWatchObjectKey_CopyValueIsolatesMutations(t *testing.T) {
	var read atomic.Bool
	w := makeWatchedCol(&read)

	copied, ok := CopyValue(w).(Object)
	if !ok {
		t.Fatalf("expected Object, got %T", CopyValue(w))
	}
	copied.Insert(StringTerm("name"), StringTerm("mutated"))
	if got := w.Get(StringTerm("name")); !got.Equal(StringTerm("email")) {
		t.Fatalf("original watched object was mutated: got %v", got)
	}
	if !read.Load() {
		t.Fatal("CopyValue on watched object must mark read")
	}
}

func TestWatchObjectKey_ObjectFromObjectMarksRead(t *testing.T) {
	var read atomic.Bool
	w := makeWatchedCol(&read)

	got := objectFromObject(w)
	if got.Len() != 3 {
		t.Fatalf("expected len 3, got %d", got.Len())
	}
	if !read.Load() {
		t.Fatal("objectFromObject on watched object must mark read")
	}
}

func TestWatchObjectKey_NestedWatchers(t *testing.T) {
	var readA, readB atomic.Bool
	base := NewObject(
		[2]*Term{StringTerm("a"), StringTerm("1")},
		[2]*Term{StringTerm("b"), StringTerm("2")},
	)
	nested := WatchObjectKey(WatchObjectKey(base, "a", &readA), "b", &readB)

	if cmp := base.Compare(nested); cmp != 0 {
		t.Fatalf("expected Compare == 0, got %d", cmp)
	}
	if !readA.Load() || !readB.Load() {
		t.Fatal("Compare against nested watched objects must mark both watchers as read")
	}

	readA.Store(false)
	readB.Store(false)
	if !ValueEqual(base, nested) {
		t.Fatal("expected ValueEqual == true")
	}
	if !readA.Load() || !readB.Load() {
		t.Fatal("ValueEqual against nested watched objects must mark both watchers as read")
	}
}
