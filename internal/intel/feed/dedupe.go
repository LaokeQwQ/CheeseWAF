package feed

import (
	"encoding/hex"
	"fmt"
	"sync"
)

// Dedupe tracks accepted identifiers and content hashes per source and
// rejects duplicate or replayed items. It is safe for concurrent use.
type Dedupe struct {
	mu      sync.Mutex
	sources map[string]*dedupeState
}

const maxDedupeEntries = 4096

type dedupeState struct {
	mu           sync.Mutex
	started      bool
	lastSequence uint64
	ids          map[string]struct{}
	hashes       map[string]struct{}
	order        []dedupeEntry
}

type dedupeEntry struct {
	id   string
	hash string
}

// Rejection records an item rejected by Filter or FilterWithCommit.
type Rejection struct {
	Item FeedItem
	Err  error
}

// NewDedupe returns an empty deduplication state.
func NewDedupe() *Dedupe {
	return &Dedupe{sources: make(map[string]*dedupeState)}
}

// Accept records one normalized item at the given source sequence. The
// sequence must not move backwards for a source; equal sequences are allowed
// so one fetch can share the sequence across its items. A repeated external ID
// or content hash is rejected. Accept recomputes the canonical hash and
// rejects a caller-supplied hash that does not match the item content.
func (d *Dedupe) Accept(sourceID string, sequence uint64, item FeedItem) error {
	_, rejected, err := d.FilterWithCommit(sourceID, sequence, []FeedItem{item}, nil)
	if err != nil {
		return err
	}
	if len(rejected) > 0 {
		return rejected[0].Err
	}
	return nil
}

// Filter accepts every eligible item and returns the accepted normalized items
// together with the rejections. Items are evaluated in order and accepted
// state is committed as it goes. Use FilterWithCommit when acceptance depends
// on a durable sink succeeding first.
func (d *Dedupe) Filter(sourceID string, sequence uint64, items []FeedItem) ([]FeedItem, []Rejection) {
	accepted, rejected, _ := d.FilterWithCommit(sourceID, sequence, items, nil)
	return accepted, rejected
}

// FilterWithCommit filters a batch and commits its deduplication state only
// after commit returns nil. The callback runs while this source's dedupe state
// is locked: concurrent batches for the same source are serialized, while
// different sources remain independent. The callback must not call methods on
// this Dedupe, which could deadlock when concurrent commits involve multiple
// sources. It should persist accepted items
// idempotently, because a process may stop after durable delivery but before
// this in-memory dedupe state is committed.
//
// If commit is nil, the accepted items are recorded immediately, matching
// Filter's behavior. If commit fails, the eligible items are returned but are
// not marked as accepted, allowing a later fetch to retry them.
func (d *Dedupe) FilterWithCommit(sourceID string, sequence uint64, items []FeedItem, commit func([]FeedItem) error) ([]FeedItem, []Rejection, error) {
	accepted := make([]FeedItem, 0, len(items))
	rejected := make([]Rejection, 0)
	if sourceID == "" {
		for _, item := range items {
			_, err := prepareForDedupe(sourceID, item)
			rejected = append(rejected, Rejection{Item: item, Err: err})
		}
		return accepted, rejected, nil
	}
	if len(items) == 0 {
		return accepted, rejected, nil
	}

	type preparedItem struct {
		original   FeedItem
		normalized FeedItem
		err        error
	}
	prepared := make([]preparedItem, len(items))
	validCount := 0
	for index, item := range items {
		normalized, err := prepareForDedupe(sourceID, item)
		prepared[index] = preparedItem{original: item, normalized: normalized, err: err}
		if err == nil {
			validCount++
		}
	}
	if validCount == 0 {
		for _, item := range prepared {
			rejected = append(rejected, Rejection{Item: item.original, Err: item.err})
		}
		return accepted, rejected, nil
	}

	state := d.lockState(sourceID)
	defer state.mu.Unlock()

	// Filter against both committed state and this not-yet-committed batch.
	// Keeping the new IDs local until commit succeeds prevents a failed sink
	// from permanently poisoning the source's retry set.
	seenIDs := make(map[string]struct{}, len(items))
	seenHashes := make(map[string]struct{}, len(items))
	for _, item := range prepared {
		normalized, err := item.normalized, item.err
		if err == nil && state.started && sequence < state.lastSequence {
			err = fmt.Errorf("%w: source %q sequence %d is behind %d", ErrReplay, sourceID, sequence, state.lastSequence)
		}
		if err == nil {
			if _, exists := state.ids[normalized.ExternalID]; exists {
				err = fmt.Errorf("%w: source %q external id %q", ErrDuplicate, sourceID, normalized.ExternalID)
			}
		}
		if err == nil {
			if _, exists := state.hashes[normalized.ContentHash]; exists {
				err = fmt.Errorf("%w: source %q content hash %s", ErrDuplicate, sourceID, normalized.ContentHash)
			}
		}
		if err == nil {
			if _, exists := seenIDs[normalized.ExternalID]; exists {
				err = fmt.Errorf("%w: source %q external id %q", ErrDuplicate, sourceID, normalized.ExternalID)
			}
		}
		if err == nil {
			if _, exists := seenHashes[normalized.ContentHash]; exists {
				err = fmt.Errorf("%w: source %q content hash %s", ErrDuplicate, sourceID, normalized.ContentHash)
			}
		}
		if err != nil {
			rejected = append(rejected, Rejection{Item: item.original, Err: err})
			continue
		}

		accepted = append(accepted, normalized)
		seenIDs[normalized.ExternalID] = struct{}{}
		seenHashes[normalized.ContentHash] = struct{}{}
	}

	if len(accepted) > 0 && commit != nil {
		// Keep the staged canonical IDs/hashes private from callback mutation.
		if err := commit(append([]FeedItem(nil), accepted...)); err != nil {
			return accepted, rejected, err
		}
	}
	for _, item := range accepted {
		state.record(item, sequence)
	}
	return accepted, rejected, nil
}

// Reset forgets everything recorded for a source. It is intended for an
// explicit operator reset, not routine ingestion.
func (d *Dedupe) Reset(sourceID string) {
	for {
		d.mu.Lock()
		state := d.sources[sourceID]
		d.mu.Unlock()
		if state == nil {
			return
		}

		state.mu.Lock()
		d.mu.Lock()
		if d.sources[sourceID] != state {
			d.mu.Unlock()
			state.mu.Unlock()
			continue
		}
		delete(d.sources, sourceID)
		d.mu.Unlock()
		state.mu.Unlock()
		return
	}
}

func (d *Dedupe) lockState(sourceID string) *dedupeState {
	for {
		d.mu.Lock()
		if d.sources == nil {
			d.sources = make(map[string]*dedupeState)
		}
		state := d.sources[sourceID]
		if state == nil {
			state = &dedupeState{
				ids:    make(map[string]struct{}),
				hashes: make(map[string]struct{}),
			}
			d.sources[sourceID] = state
		}
		d.mu.Unlock()

		state.mu.Lock()
		d.mu.Lock()
		current := d.sources[sourceID] == state
		d.mu.Unlock()
		if current {
			return state
		}
		state.mu.Unlock()
	}
}

func (state *dedupeState) record(item FeedItem, sequence uint64) {
	if state.ids == nil {
		state.ids = make(map[string]struct{})
	}
	if state.hashes == nil {
		state.hashes = make(map[string]struct{})
	}
	state.ids[item.ExternalID] = struct{}{}
	state.hashes[item.ContentHash] = struct{}{}
	state.order = append(state.order, dedupeEntry{id: item.ExternalID, hash: item.ContentHash})
	if len(state.order) > maxDedupeEntries {
		oldest := state.order[0]
		state.order = state.order[1:]
		delete(state.ids, oldest.id)
		delete(state.hashes, oldest.hash)
	}
	state.lastSequence = sequence
	state.started = true
}

func prepareForDedupe(sourceID string, item FeedItem) (FeedItem, error) {
	if sourceID == "" {
		return FeedItem{}, fmt.Errorf("%w: source id is required", ErrInvalid)
	}
	if item.SourceID != "" && item.SourceID != sourceID {
		return FeedItem{}, fmt.Errorf("%w: item source id %q does not match %q", ErrInvalid, item.SourceID, sourceID)
	}
	normalized, err := Normalize(item)
	if err != nil {
		return FeedItem{}, err
	}
	if item.ContentHash != "" {
		if len(item.ContentHash) != 64 {
			return FeedItem{}, fmt.Errorf("%w: content hash must be sha256 hex", ErrInvalid)
		}
		if _, err := hex.DecodeString(item.ContentHash); err != nil {
			return FeedItem{}, fmt.Errorf("%w: content hash must be sha256 hex", ErrInvalid)
		}
		if item.ContentHash != normalized.ContentHash {
			return FeedItem{}, fmt.Errorf("%w: content hash does not match item content", ErrInvalid)
		}
	}
	normalized.SourceID = sourceID
	return normalized, nil
}
