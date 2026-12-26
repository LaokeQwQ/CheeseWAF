package engine

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

type scopedProbe struct {
	staticPipelineDetector
	site  string
	calls *atomic.Int32
}

func (s scopedProbe) DetectionSiteID() string { return s.site }
func (s scopedProbe) Detect(_ context.Context, r *RequestContext) (*DetectionResult, error) {
	s.calls.Add(1)
	if r.SiteID != s.site {
		return nil, errors.New("wrong site")
	}
	return s.result, nil
}

func TestPipelineScopesPreserveRegistrationOrder(t *testing.T) {
	global := func(id string, priority int) staticPipelineDetector {
		return staticPipelineDetector{id: id, priority: priority, result: &DetectionResult{DetectorID: id, Action: ActionPass}}
	}
	var first, other atomic.Int32
	a := func(id string, priority int) scopedProbe { return scopedProbe{global(id, priority), "a", &first} }
	b := func(id string, priority int) scopedProbe { return scopedProbe{global(id, priority), "b", &other} }
	original := []Detector{a("local-1", 290), b("other-sem", 290), nil, a("pre-a", 100), b("pre-b", 100)}
	p := NewPipeline(original...)
	// Callers retain their input and a copy of the sorted detector list.
	if original[0].ID() != "local-1" || original[2] != nil {
		t.Fatal("constructor modified its input")
	}
	clear(original)
	published := p.Detectors()
	if len(published) != 4 || published[0].ID() != "pre-a" || published[3].ID() != "other-sem" {
		t.Fatalf("unexpected detector list: %v", published)
	}
	clear(published)
	check := func(site string, want ...string) {
		t.Helper()
		req := &RequestContext{SiteID: site}
		result, err := p.Detect(context.Background(), req)
		if err != nil || result == nil || result.Detected || req.Metadata["detection_analysis_incomplete"] == true {
			t.Fatalf("site %s: result=%+v err=%v", site, result, err)
		}
		var got []string
		for _, r := range req.Results {
			got = append(got, r.DetectorID)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("site %q: got %v, want %v", site, got, want)
		}
	}
	check("a", "pre-a", "local-1")
	check("missing")
	if first.Load() != 2 || other.Load() != 0 {
		t.Fatalf("scoped calls: a=%d b=%d", first.Load(), other.Load())
	}
	p.Add(nil)
	p.Add(global("common", 290))
	p.Add(a("local-2", 290))
	p.Add(global("pre-all", 100))
	check("a", "pre-a", "pre-all", "local-1", "common", "local-2")
	check("b", "pre-b", "pre-all", "other-sem", "common")
	check("missing", "pre-all", "common")
	if first.Load() != 5 || other.Load() != 2 {
		t.Fatalf("mixed calls: a=%d b=%d", first.Load(), other.Load())
	}
}

func TestPipelineSiteIndexIsPublishedWithDetectors(t *testing.T) {
	p := NewPipeline(nil)
	if p.Detectors() != nil {
		t.Fatal("empty pipeline should have no detectors")
	}
	var wg sync.WaitGroup
	var calls atomic.Int32
	for _, site := range []string{"a", "b", "c"} {
		wg.Go(func() {
			for i := range 30 {
				p.Add(scopedProbe{staticPipelineDetector: staticPipelineDetector{priority: 100 + i}, site: site, calls: &calls})
				snapshot := p.snapshot.Load()
				local := snapshot.forSite(site)
				if len(local.preFilters) != i+1 || len(local.semanticGroup) != 0 {
					t.Errorf("site %q: incomplete generation at %d", site, i)
					return
				}
				for _, d := range local.preFilters {
					if d.(scopedProbe).site != site {
						t.Errorf("site %q: received a detector for a different site", site)
						return
					}
				}
			}
		})
	}
	wg.Wait()
	if len(p.Detectors()) != 90 {
		t.Fatal("concurrent add lost detectors")
	}

	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("catalog"))
	req.ContentLength = -1
	ctx, err := NewRequestContextDeferredBody(req, "unconfigured", nil, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.Detect(context.Background(), ctx); !errors.Is(err, ErrRequestBodyTooLarge) {
		t.Fatalf("unexpected body result %v", err)
	}
	if calls.Load() != 0 {
		t.Fatal("unknown site ran scoped detectors")
	}
}

type scopedIncomplete struct {
	pipelineIncompleteDetector
	site string
}

func (d scopedIncomplete) DetectionSiteID() string { return d.site }

func TestPipelineScopedIncompleteKeepsFirstReason(t *testing.T) {
	for _, err := range []error{&pipelineInputIncompleteError{reason: "second"}, errors.New("later failure")} {
		pre := scopedIncomplete{pipelineIncompleteDetector{priority: 250, err: &pipelineInputIncompleteError{reason: "first"}}, "a"}
		sem := scopedIncomplete{pipelineIncompleteDetector{priority: 290, err: err}, "a"}
		for _, site := range []string{"a", "b"} {
			p := NewPipeline(pre, sem, scopedIncomplete{pipelineIncompleteDetector{priority: 300}, site})
			ctx := &RequestContext{SiteID: "a", Metadata: map[string]any{"budget_exhausted_policy": "observe"}}
			result, detectErr := p.Detect(context.Background(), ctx)
			if detectErr != nil || result == nil || result.Action != ActionLog || ctx.Metadata["detection_analysis_incomplete_reason"] != "first" {
				t.Errorf("last site %q: %v result=%v err=%v reason=%v", site, err, result, detectErr, ctx.Metadata["detection_analysis_incomplete_reason"])
			}
		}
	}
}
