package nvd_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"security-hub/internal/system"
	"security-hub/internal/system/nvd"
)

const page = `{
  "totalResults": 7,
  "vulnerabilities": [
    {"cve": {
      "id": "CVE-2021-0001",
      "published": "2021-03-04T05:06:07.000",
      "lastModified": "2024-01-02T03:04:05.123",
      "descriptions": [
        {"lang": "es", "value": "no"},
        {"lang": "en", "value": "A camera exposes an unauthenticated RTSP stream."}
      ],
      "metrics": {
        "cvssMetricV31": [
          {"type": "Secondary", "cvssData": {"version": "3.1", "vectorString": "SECONDARY", "baseScore": 4.2}},
          {"type": "Primary",   "cvssData": {"version": "3.1", "vectorString": "PRIMARY",   "baseScore": 9.8}}
        ]
      },
      "references": [{"url": "https://example.test/a"}, {"url": "https://example.test/b"}]
    }},
    {"cve": {
      "id": "CVE-2019-0002",
      "published": "2019-01-01T00:00:00.000",
      "lastModified": "2019-01-01T00:00:00.000",
      "descriptions": [{"lang": "en", "value": "Older record scored under v2 only."}],
      "metrics": {"cvssMetricV2": [{"type": "Primary", "cvssData": {"version": "2.0", "vectorString": "AV:N", "baseScore": 5.0}}]}
    }},
    {"cve": {
      "id": "CVE-2026-0003",
      "descriptions": [{"lang": "en", "value": "Awaiting analysis, no score yet."}]
    }}
  ]
}`

func serve(t *testing.T, handler http.HandlerFunc) *nvd.Catalog {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return nvd.New(nvd.Options{BaseURL: srv.URL, UserAgent: "test"})
}

func TestSearchParsesACatalogPage(t *testing.T) {
	var gotQuery string
	catalog := serve(t, func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.Query().Get("keywordSearch")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(page))
	})

	result, err := catalog.Search(context.Background(), system.VulnerabilityQuery{
		Keywords: []string{"TP-Link", "Tapo C200"}, Limit: 50,
	})
	if err != nil {
		t.Fatalf("Search: %v", err)
	}

	if gotQuery != "TP-Link Tapo C200" {
		t.Errorf("keywordSearch = %q; the keywords must reach the catalogue as one phrase", gotQuery)
	}
	if len(result.Records) != 3 {
		t.Fatalf("got %d records, want 3", len(result.Records))
	}
	if result.Total != 7 {
		t.Errorf("Total = %d, want 7", result.Total)
	}

	first := result.Records[0]
	if first.Description != "A camera exposes an unauthenticated RTSP stream." {
		t.Errorf("the English description was not preferred: %q", first.Description)
	}
	if len(first.References) != 2 {
		t.Errorf("got %d references, want 2", len(first.References))
	}
	if want := time.Date(2021, 3, 4, 5, 6, 7, 0, time.UTC); !first.Published.Equal(want) {
		t.Errorf("Published = %v, want %v — NVD stamps timestamps with no zone offset", first.Published, want)
	}
}

func TestSearchPrefersThePrimaryScorer(t *testing.T) {
	catalog := serve(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(page)) })

	result, err := catalog.Search(context.Background(), system.VulnerabilityQuery{Keywords: []string{"x"}})
	if err != nil {
		t.Fatalf("Search: %v", err)
	}

	if got := result.Records[0]; got.CVSSScore != 9.8 || got.CVSSVector != "PRIMARY" {
		t.Errorf("took the secondary score: %v / %q", got.CVSSScore, got.CVSSVector)
	}
	if got := result.Records[1]; got.CVSSVersion != "2.0" || got.CVSSScore != 5.0 {
		t.Errorf("a v2-only record lost its score: %v / %q", got.CVSSScore, got.CVSSVersion)
	}
	if got := result.Records[2]; got.CVEID != "CVE-2026-0003" || got.CVSSScore != 0 {
		t.Errorf("an unanalysed record was mangled: %+v", got)
	}
}

func TestSearchReportsARefusal(t *testing.T) {
	catalog := serve(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	})

	_, err := catalog.Search(context.Background(), system.VulnerabilityQuery{Keywords: []string{"x"}})
	if err == nil {
		t.Fatal("a 403 was reported as success")
	}
	if !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "request budget") {
		t.Errorf("the refusal does not say what a 403 means: %v", err)
	}
}

func TestSearchRefusesAnEmptyPhrase(t *testing.T) {
	var called bool
	catalog := serve(t, func(w http.ResponseWriter, r *http.Request) { called = true })

	_, err := catalog.Search(context.Background(), system.VulnerabilityQuery{Keywords: []string{"  "}})
	if !errors.Is(err, nvd.ErrEmptyQuery) {
		t.Errorf("err = %v, want ErrEmptyQuery", err)
	}
	if called {
		t.Error("an empty phrase spent a request against the rate budget")
	}
}

func TestStatusCostsNoRequest(t *testing.T) {
	var requests int
	catalog := serve(t, func(w http.ResponseWriter, r *http.Request) {
		requests++
		_, _ = w.Write([]byte(page))
	})

	before, err := catalog.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if requests != 0 {
		t.Fatalf("Status issued %d request(s)", requests)
	}
	if before.Reachable {
		t.Error("an unqueried catalogue reports itself reachable")
	}
	if !strings.Contains(before.Budget, "no API key") {
		t.Errorf("Budget = %q; it must state which budget is in force", before.Budget)
	}

	if _, err := catalog.Search(context.Background(), system.VulnerabilityQuery{Keywords: []string{"x"}}); err != nil {
		t.Fatalf("Search: %v", err)
	}
	after, err := catalog.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !after.Reachable || after.Queries != 1 || after.LastQueryAt.IsZero() {
		t.Errorf("a successful query left the status unchanged: %+v", after)
	}
}
