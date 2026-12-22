package ast

import (
	"encoding/json"
	"sync/atomic"
)

// WatchObjectKey wraps obj so any operation that reads or observes the value of
// key (Get(key), Find(key...), iteration, comparison, serialization, set
// membership, or use as an object key) sets *read to true. Computing Hash()
// alone (for example when obj is stored inside an array or an object's value
// slot) does not mark key as read.
func WatchObjectKey(obj Object, key string, read *atomic.Bool) Object {
	return &watchedObj{
		inner: obj,
		key:   String(key),
		read:  read,
	}
}

type watchedObj struct {
	inner Object
	key   String
	read  *atomic.Bool
}

func (w *watchedObj) markRead() {
	if w.read != nil {
		w.read.Store(true)
	}
}

func (w *watchedObj) isWatchedKey(k *Term) bool {
	s, ok := k.Value.(String)
	return ok && s == w.key
}

func (w *watchedObj) Get(k *Term) *Term {
	if w.isWatchedKey(k) {
		w.markRead()
	}
	return w.inner.Get(k)
}

func (w *watchedObj) Find(path Ref) (Value, error) {
	if len(path) == 0 {
		return w, nil
	}
	if w.isWatchedKey(path[0]) {
		w.markRead()
	}
	return w.inner.Find(path)
}

func (w *watchedObj) Len() int {
	return w.inner.Len()
}

func (w *watchedObj) Hash() int {
	return w.inner.Hash()
}

func (w *watchedObj) IsGround() bool {
	return w.inner.IsGround()
}

func (w *watchedObj) Keys() []*Term {
	return w.inner.Keys()
}

func (w *watchedObj) KeysIterator() ObjectKeysIterator {
	return w.inner.KeysIterator()
}

func (w *watchedObj) Compare(other Value) int {
	w.markRead()
	if ow, ok := other.(*watchedObj); ok {
		ow.markRead()
		other = ow.inner
	}
	return w.inner.Compare(other)
}

func (w *watchedObj) Equal(other Value) bool {
	w.markRead()
	if ow, ok := other.(*watchedObj); ok {
		ow.markRead()
		other = ow.inner
	}
	return ValueEqual(w.inner, other)
}

func (w *watchedObj) Copy() Object {
	w.markRead()
	return w.inner.Copy()
}

func (w *watchedObj) Insert(k, v *Term) {
	w.markRead()
	w.inner.Insert(k, v)
}

func (w *watchedObj) Iter(f func(*Term, *Term) error) error {
	w.markRead()
	return w.inner.Iter(f)
}

func (w *watchedObj) Until(f func(*Term, *Term) bool) bool {
	w.markRead()
	return w.inner.Until(f)
}

func (w *watchedObj) Foreach(f func(*Term, *Term)) {
	w.markRead()
	w.inner.Foreach(f)
}

func (w *watchedObj) Map(f func(*Term, *Term) (*Term, *Term, error)) (Object, error) {
	w.markRead()
	return w.inner.Map(f)
}

func (w *watchedObj) Diff(other Object) Object {
	w.markRead()
	if ow, ok := other.(*watchedObj); ok {
		ow.markRead()
		other = ow.inner
	}
	return w.inner.Diff(other)
}

func (w *watchedObj) Intersect(other Object) [][3]*Term {
	w.markRead()
	if ow, ok := other.(*watchedObj); ok {
		ow.markRead()
		other = ow.inner
	}
	return w.inner.Intersect(other)
}

func (w *watchedObj) Merge(other Object) (Object, bool) {
	w.markRead()
	if ow, ok := other.(*watchedObj); ok {
		ow.markRead()
		other = ow.inner
	}
	return w.inner.Merge(other)
}

func (w *watchedObj) MergeWith(other Object, conflictResolver func(v1, v2 *Term) (*Term, bool)) (Object, bool) {
	w.markRead()
	if ow, ok := other.(*watchedObj); ok {
		ow.markRead()
		other = ow.inner
	}
	return w.inner.MergeWith(other, conflictResolver)
}

func (w *watchedObj) Filter(filter Object) (Object, error) {
	w.markRead()
	if ow, ok := filter.(*watchedObj); ok {
		ow.markRead()
		filter = ow.inner
	}
	return w.inner.Filter(filter)
}

func (w *watchedObj) String() string {
	w.markRead()
	return w.inner.String()
}

func (w *watchedObj) StringLength() int {
	w.markRead()
	return w.inner.StringLength()
}

func (w *watchedObj) AppendText(buf []byte) ([]byte, error) {
	w.markRead()
	if ta, ok := w.inner.(interface{ AppendText([]byte) ([]byte, error) }); ok {
		return ta.AppendText(buf)
	}
	return append(buf, w.inner.String()...), nil
}

func (w *watchedObj) MarshalJSON() ([]byte, error) {
	w.markRead()
	return json.Marshal(w.inner)
}

func (w *watchedObj) get(k *Term) *objectElem {
	return w.inner.get(k)
}

func hasWatched(v Value) bool {
	switch x := v.(type) {
	case *watchedObj:
		return true
	case *Array:
		return x.watched
	case *object:
		return x.watched
	default:
		return false
	}
}

func markWatched(v Value) {
	switch x := v.(type) {
	case *watchedObj:
		x.markRead()
	case *Array:
		if !x.watched {
			return
		}
		for _, elem := range x.elems {
			markWatched(elem.Value)
		}
	case *object:
		if !x.watched {
			return
		}
		for _, node := range x.keys {
			markWatched(node.key.Value)
			markWatched(node.value.Value)
		}
	}
}
