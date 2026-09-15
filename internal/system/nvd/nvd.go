package nvd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"security-hub/internal/system"
)

const (
	DefaultBaseURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

	unkeyedInterval = 6 * time.Second
	keyedInterval   = 600 * time.Millisecond

	maxResultsPerPage = 2000
	maxRetries        = 2
	maxResponseBytes  = 16 << 20
)

type Options struct {
	BaseURL   string
	APIKey    string
	Timeout   time.Duration
	UserAgent string
	Client    *http.Client
}

type Catalog struct {
	base      string
	apiKey    string
	userAgent string
	client    *http.Client
	limiter   *rate.Limiter

	mu      sync.Mutex
	queries int
	lastAt  time.Time
	lastErr string
	ok      bool
	probed  bool
}

var _ system.VulnerabilityCatalog = (*Catalog)(nil)

func New(opts Options) *Catalog {
	base := opts.BaseURL
	if base == "" {
		base = DefaultBaseURL
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	ua := opts.UserAgent
	if ua == "" {
		ua = "securityhub-api"
	}

	interval := unkeyedInterval
	if opts.APIKey != "" {
		interval = keyedInterval
	}

	return &Catalog{
		base:      base,
		apiKey:    opts.APIKey,
		userAgent: ua,
		client:    client,
		limiter:   rate.NewLimiter(rate.Every(interval), 1),
	}
}

func (c *Catalog) Status(ctx context.Context) (system.CatalogStatus, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	budget := "5 requests / 30s (no API key)"
	if c.apiKey != "" {
		budget = "50 requests / 30s (API key in force)"
	}
	return system.CatalogStatus{
		Source:      string(sourceName),
		Endpoint:    c.base,
		Reachable:   c.probed && c.ok,
		Authorized:  c.apiKey != "",
		LastError:   c.lastErr,
		LastQueryAt: c.lastAt,
		Queries:     c.queries,
		Budget:      budget,
	}, nil
}

const sourceName = "nvd"

var ErrEmptyQuery = errors.New("nvd: a search needs at least one keyword")

func (c *Catalog) Search(ctx context.Context, q system.VulnerabilityQuery) (system.VulnerabilityResult, error) {
	phrase := strings.TrimSpace(strings.Join(q.Keywords, " "))
	if phrase == "" {
		return system.VulnerabilityResult{}, ErrEmptyQuery
	}

	limit := q.Limit
	if limit <= 0 || limit > maxResultsPerPage {
		limit = maxResultsPerPage
	}

	params := url.Values{}
	params.Set("keywordSearch", phrase)
	params.Set("resultsPerPage", strconv.Itoa(limit))

	page, err := c.get(ctx, c.base+"?"+params.Encode())
	c.record(phrase, err)
	if err != nil {
		return system.VulnerabilityResult{}, err
	}

	result := system.VulnerabilityResult{
		Query:       phrase,
		Total:       page.TotalResults,
		Records:     make([]system.Vulnerability, 0, len(page.Vulnerabilities)),
		RetrievedAt: time.Now().UTC(),
		Source:      sourceName,
	}
	for _, item := range page.Vulnerabilities {
		if v, ok := convert(item.CVE); ok {
			result.Records = append(result.Records, v)
		}
	}
	return result, nil
}

func (c *Catalog) record(phrase string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.queries++
	c.lastAt = time.Now().UTC()
	c.probed = true
	c.ok = err == nil
	c.lastErr = ""
	if err != nil {
		c.lastErr = err.Error()
	}
}

func (c *Catalog) get(ctx context.Context, endpoint string) (page, error) {
	var last error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if err := c.limiter.Wait(ctx); err != nil {
			return page{}, fmt.Errorf("nvd: waiting for the request budget: %w", err)
		}

		p, retryable, err := c.attempt(ctx, endpoint)
		if err == nil {
			return p, nil
		}
		last = err
		if !retryable || attempt == maxRetries {
			break
		}
		select {
		case <-ctx.Done():
			return page{}, ctx.Err()
		case <-time.After(time.Duration(attempt+1) * time.Second):
		}
	}
	return page{}, last
}

func (c *Catalog) attempt(ctx context.Context, endpoint string) (page, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return page{}, false, fmt.Errorf("nvd: build request: %w", err)
	}
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", "application/json")
	if c.apiKey != "" {
		req.Header.Set("apiKey", c.apiKey)
	}

	res, err := c.client.Do(req)
	if err != nil {
		return page{}, true, fmt.Errorf("nvd: request failed: %w", err)
	}
	defer func() { _ = res.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes))
	if err != nil {
		return page{}, true, fmt.Errorf("nvd: read response: %w", err)
	}

	if res.StatusCode != http.StatusOK {
		return page{}, retryableStatus(res.StatusCode),
			fmt.Errorf("nvd: %s answered %s%s", endpoint, res.Status, hint(res.StatusCode))
	}

	var p page
	if err := json.Unmarshal(body, &p); err != nil {
		return page{}, false, fmt.Errorf("nvd: decode response: %w", err)
	}
	return p, false, nil
}

func retryableStatus(code int) bool {
	return code == http.StatusTooManyRequests || code >= http.StatusInternalServerError
}

func hint(code int) string {
	switch code {
	case http.StatusForbidden:
		return " — NVD returns 403 both for an exceeded request budget and for a rejected API key"
	case http.StatusNotFound:
		return " — check cve.nvd_base_url"
	}
	return ""
}

type page struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE cve `json:"cve"`
	} `json:"vulnerabilities"`
}

type cve struct {
	ID           string `json:"id"`
	Published    string `json:"published"`
	LastModified string `json:"lastModified"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics struct {
		V31 []metric `json:"cvssMetricV31"`
		V30 []metric `json:"cvssMetricV30"`
		V2  []metric `json:"cvssMetricV2"`
	} `json:"metrics"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
}

type metric struct {
	Type     string `json:"type"`
	CVSSData struct {
		Version      string  `json:"version"`
		VectorString string  `json:"vectorString"`
		BaseScore    float64 `json:"baseScore"`
	} `json:"cvssData"`
}

func convert(in cve) (system.Vulnerability, bool) {
	if in.ID == "" {
		return system.Vulnerability{}, false
	}

	out := system.Vulnerability{
		CVEID:        in.ID,
		Published:    parseTime(in.Published),
		LastModified: parseTime(in.LastModified),
		Description:  description(in),
	}

	if m, ok := bestMetric(in); ok {
		out.CVSSScore = m.CVSSData.BaseScore
		out.CVSSVector = m.CVSSData.VectorString
		out.CVSSVersion = m.CVSSData.Version
	}

	for _, ref := range in.References {
		if ref.URL != "" {
			out.References = append(out.References, ref.URL)
		}
	}
	return out, true
}

func bestMetric(in cve) (metric, bool) {
	for _, set := range [][]metric{in.Metrics.V31, in.Metrics.V30, in.Metrics.V2} {
		if len(set) == 0 {
			continue
		}
		for _, m := range set {
			if m.Type == "Primary" {
				return m, true
			}
		}
		return set[0], true
	}
	return metric{}, false
}

func description(in cve) string {
	for _, d := range in.Descriptions {
		if d.Lang == "en" {
			return d.Value
		}
	}
	if len(in.Descriptions) > 0 {
		return in.Descriptions[0].Value
	}
	return ""
}

var timeLayouts = []string{
	"2006-01-02T15:04:05.000",
	"2006-01-02T15:04:05",
	time.RFC3339,
}

func parseTime(raw string) time.Time {
	for _, layout := range timeLayouts {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}
