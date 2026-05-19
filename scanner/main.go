package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sukrajchaudhary/web-vuln-scanner/internal/config"
	"github.com/sukrajchaudhary/web-vuln-scanner/internal/crawler"
	"github.com/sukrajchaudhary/web-vuln-scanner/internal/network"
	"github.com/sukrajchaudhary/web-vuln-scanner/internal/scanner"
	"github.com/sukrajchaudhary/web-vuln-scanner/pkg/models"
)

type scanFn func(context.Context, string) ([]models.Vulnerability, error)

type check struct {
	name    string
	enabled bool
	run     scanFn
	perURL  bool // true = run for every crawled URL; false = run once on the seed
}

func main() {
	cfg, err := config.Parse()
	if err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(2)
	}

	if cfg.Verbose {
		log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	} else {
		log.SetFlags(0)
	}
	log.SetOutput(os.Stderr)

	report := models.ScanReport{
		Target:    cfg.Target,
		StartedAt: time.Now(),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	http := scanner.NewHTTPClientWithOptions(scanner.ClientOptions{
		Timeout:     cfg.Timeout,
		UserAgent:   cfg.UserAgent,
		Headers:     cfg.Headers,
		Cookie:      cfg.Cookie,
		BearerToken: cfg.BearerToken,
		BasicAuth:   cfg.BasicAuth,
	})
	secretScanner := scanner.NewSecretScannerWithOptions(http, scanner.LeakCaptureOptions{EvidenceDir: cfg.EvidenceDir})
	sensitiveScanner := scanner.NewSensitiveFilesScannerWithOptions(http, scanner.LeakCaptureOptions{EvidenceDir: cfg.EvidenceDir})

	checks := []check{
		{"sql-injection", cfg.EnableSQLi, scanner.NewSQLInjectionScanner(http).Scan, true},
		{"xss", cfg.EnableXSS, scanner.NewXSSScanner(http).Scan, true},
		{"csrf", cfg.EnableCSRF, scanner.NewCSRFScanner(http).Scan, true},
		{"security-headers", cfg.EnableHdrs, scanner.NewHeadersScanner(http).Scan, true},
		{"secrets", cfg.EnableSecrets, secretScanner.Scan, true},
		{"cookies", cfg.EnableCookies, scanner.NewCookieScanner(http).Scan, true},
		{"sensitive-files", cfg.EnableSensitive, sensitiveScanner.Scan, false},
		{"cors", cfg.EnableCORS, scanner.NewCORSScanner(http).Scan, true},
		{"open-redirect", cfg.EnableOpenRedirect, scanner.NewOpenRedirectScanner(http).Scan, true},
		{"methods", cfg.EnableMethods, scanner.NewHTTPMethodsScanner(http).Scan, true},
		{"dir-listing", cfg.EnableDirListing, scanner.NewDirectoryListingScanner(http).Scan, true},
		{"tls", cfg.EnableTLS, network.NewTLSScanner(cfg.Timeout).Scan, false},
		{"port-scan", cfg.EnablePorts, network.NewPortScanner(cfg.Timeout, cfg.Concurrency).Scan, false},
	}

	urls := []string{cfg.Target}
	if cfg.EnableCrawl {
		log.Printf("crawling (max-urls=%d, max-depth=%d)…", cfg.MaxURLs, cfg.MaxDepth)
		c := crawler.New(http, cfg.MaxURLs, cfg.MaxDepth)
		discovered, err := c.Crawl(ctx, cfg.Target)
		if err != nil {
			log.Printf("crawl failed: %v", err)
		} else {
			urls = discovered
			log.Printf("crawled %d URLs", len(urls))
		}
	}

	for _, ck := range checks {
		if !ck.enabled {
			continue
		}
		targets := []string{cfg.Target}
		if ck.perURL {
			targets = urls
		}
		for _, t := range targets {
			if cfg.Verbose {
				log.Printf("[%s] %s", ck.name, t)
			}
			vulns, err := ck.run(ctx, t)
			if err != nil {
				log.Printf("[%s] %s: %v", ck.name, t, err)
				continue
			}
			for _, v := range vulns {
				report.Add(v)
			}
		}
	}

	report.FinishedAt = time.Now()

	if err := writeReport(&report, cfg); err != nil {
		fmt.Fprintf(os.Stderr, "write report: %v\n", err)
		os.Exit(1)
	}
	if shouldFailBuild(report.Vulnerabilities, cfg.FailOn) {
		fmt.Fprintf(os.Stderr, "scan failed gate (--fail-on=%s): high-severity findings detected\n", cfg.FailOn)
		os.Exit(3)
	}
}

func writeReport(r *models.ScanReport, cfg *config.Config) error {
	out := os.Stdout
	if cfg.OutputFile != "" {
		f, err := os.Create(cfg.OutputFile)
		if err != nil {
			return err
		}
		defer f.Close()
		out = f
	}

	if cfg.OutputJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	}

	fmt.Fprintf(out, "Scan report for %s\n", r.Target)
	fmt.Fprintf(out, "Duration: %s\n", r.FinishedAt.Sub(r.StartedAt).Round(time.Millisecond))
	fmt.Fprintf(out, "Unique findings: %d\n\n", len(r.Vulnerabilities))
	for i, v := range r.Vulnerabilities {
		header := fmt.Sprintf("[%d] %s (%s)", i+1, v.Type, v.Severity)
		if v.Count > 1 {
			header += fmt.Sprintf(" — seen on %d URLs", v.Count)
		}
		fmt.Fprintln(out, header)
		fmt.Fprintf(out, "    URL:         %s\n", v.URL)
		if v.Parameter != "" {
			fmt.Fprintf(out, "    Parameter:   %s\n", v.Parameter)
		}
		if v.Payload != "" {
			fmt.Fprintf(out, "    Payload:     %s\n", v.Payload)
		}
		if v.Evidence != "" {
			fmt.Fprintf(out, "    Evidence:    %s\n", v.Evidence)
		}
		fmt.Fprintf(out, "    Description: %s\n", v.Description)
		if v.Remediation != "" {
			fmt.Fprintf(out, "    Remediation: %s\n", v.Remediation)
		}
		fmt.Fprintln(out)
	}
	writeLeakBundle(out, r.Vulnerabilities)
	return nil
}

type leakBundleEntry struct {
	Path     string
	URL      string
	Severity models.Severity
	Bytes    int
	SHA256   string
	Score    int
}

var (
	shaRe   = regexp.MustCompile(`sha256=([0-9a-f]{64})`)
	bytesRe = regexp.MustCompile(`bytes=([0-9]+)`)
)

func writeLeakBundle(out *os.File, vulns []models.Vulnerability) {
	entries := collectLeakBundle(vulns)
	if len(entries) == 0 {
		return
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Score > entries[j].Score })
	total := 0
	for _, e := range entries {
		total += e.Score
	}

	fmt.Fprintln(out, "Critical Leak Bundle")
	fmt.Fprintf(out, "Entries: %d, Total risk score: %d\n", len(entries), total)
	for i, e := range entries {
		fmt.Fprintf(out, "  [%d] %s (%s) score=%d\n", i+1, e.Path, e.Severity, e.Score)
		fmt.Fprintf(out, "      URL:    %s\n", e.URL)
		if e.Bytes > 0 {
			fmt.Fprintf(out, "      Bytes:  %d\n", e.Bytes)
		}
		if e.SHA256 != "" {
			fmt.Fprintf(out, "      SHA256: %s\n", e.SHA256)
		}
	}
	fmt.Fprintln(out)
}

func collectLeakBundle(vulns []models.Vulnerability) []leakBundleEntry {
	var entries []leakBundleEntry
	for _, v := range vulns {
		if v.Type != models.VulnSensitiveFile {
			continue
		}
		e := leakBundleEntry{
			Path:     v.Parameter,
			URL:      v.URL,
			Severity: v.Severity,
			Score:    severityScore(v.Severity),
		}
		if m := shaRe.FindStringSubmatch(strings.ToLower(v.Evidence)); len(m) == 2 {
			e.SHA256 = m[1]
		}
		if m := bytesRe.FindStringSubmatch(v.Evidence); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil {
				e.Bytes = n
			}
		}
		entries = append(entries, e)
	}
	return entries
}

func severityScore(s models.Severity) int {
	switch s {
	case models.SeverityCritical:
		return 100
	case models.SeverityHigh:
		return 70
	case models.SeverityMedium:
		return 40
	case models.SeverityLow:
		return 15
	default:
		return 5
	}
}

func shouldFailBuild(vulns []models.Vulnerability, failOn string) bool {
	gate := strings.ToLower(strings.TrimSpace(failOn))
	if gate == "" || gate == "none" {
		return false
	}
	for _, v := range vulns {
		if gate == "critical" && v.Severity == models.SeverityCritical {
			return true
		}
		if gate == "high" && (v.Severity == models.SeverityHigh || v.Severity == models.SeverityCritical) {
			return true
		}
	}
	return false
}
