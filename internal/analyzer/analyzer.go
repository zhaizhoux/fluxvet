package analyzer

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Options controls rule suppression.
type Options struct {
	Ignore map[string]bool
}

// Result aggregates findings and scores across all scanned Flux CD manifests.
type Result struct {
	FilesScanned int         `json:"files_scanned"`
	Findings     []Finding   `json:"findings"`
	Scores       []FileScore `json:"scores"`
}

// Summary counts findings by severity.
type Summary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Total    int `json:"total"`
}

// Summarize counts findings by severity.
func (r Result) Summarize() Summary {
	var s Summary
	for _, f := range r.Findings {
		switch f.Severity {
		case SeverityCritical:
			s.Critical++
		case SeverityHigh:
			s.High++
		case SeverityMedium:
			s.Medium++
		case SeverityLow:
			s.Low++
		}
		s.Total++
	}
	return s
}

// ShouldFail reports whether any finding meets or exceeds failOn.
func (r Result) ShouldFail(failOn Severity) bool {
	threshold := SeverityRank(failOn)
	if threshold == 0 {
		return false
	}
	for _, f := range r.Findings {
		if SeverityRank(f.Severity) >= threshold {
			return true
		}
	}
	return false
}

// IsFluxYAML reports whether path is a YAML file.
func IsFluxYAML(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".yaml" || ext == ".yml"
}

// AnalyzePaths walks files and directories recursively and audits Flux CD manifests.
func AnalyzePaths(paths []string, opts Options) (Result, error) {
	var files []string
	seen := make(map[string]bool)

	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return Result{}, err
		}
		if !info.IsDir() {
			if !seen[p] {
				seen[p] = true
				files = append(files, p)
			}
			continue
		}
		err = filepath.WalkDir(p, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "node_modules" || name == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			if IsFluxYAML(path) && !seen[path] {
				data, rerr := os.ReadFile(path)
				if rerr == nil && strings.Contains(string(data), ".toolkit.fluxcd.io/") {
					seen[path] = true
					files = append(files, path)
				}
			}
			return nil
		})
		if err != nil {
			return Result{}, err
		}
	}

	sort.Strings(files)

	var res Result
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return Result{}, err
		}
		sub := AnalyzeContent(f, string(data), opts)
		res.FilesScanned += sub.FilesScanned
		res.Findings = append(res.Findings, sub.Findings...)
		res.Scores = append(res.Scores, sub.Scores...)
	}
	sortFindings(res.Findings)
	return res, nil
}

var (
	secretKVRe   = regexp.MustCompile(`(?i)^\s*([a-z0-9_.-]*(?:password|passwd|secret|token|api_?key|access_?key|private_?key)[a-z0-9_.-]*)\s*:\s*["']?([^"'\s#]{4,})["']?`)
	subMinIntRe  = regexp.MustCompile(`^(\d+)s$`)
	ignoreFileRe = regexp.MustCompile(`(?i)#\s*fluxvet:ignore-file\s+([A-Z0-9,*_\s-]+)`)
	ignoreLineRe = regexp.MustCompile(`(?i)#\s*fluxvet:ignore\s+([A-Z0-9,*_\s-]+)`)
)

type yamlDoc struct {
	startLine int
	lines     []string
}

// AnalyzeContent audits one or more multi-document Flux CD YAML manifests.
func AnalyzeContent(file, content string, opts Options) Result {
	fileIg, lineIg := parseIgnores(content)

	var findings []Finding
	emit := func(ruleID string, line int, resource, msg string) {
		if opts.Ignore[ruleID] || fileIg[ruleID] || fileIg["*"] {
			return
		}
		if li := lineIg[line]; li != nil && (li[ruleID] || li["*"]) {
			return
		}
		if li := lineIg[line-1]; li != nil && (li[ruleID] || li["*"]) {
			return
		}
		rule, ok := GetRule(ruleID)
		if !ok {
			return
		}
		findings = append(findings, Finding{
			RuleID:   rule.ID,
			RuleName: rule.Name,
			Severity: rule.Severity,
			Category: rule.Category,
			CWE:      rule.CWE,
			File:     file,
			Line:     line,
			Resource: resource,
			Message:  msg,
			Fix:      rule.Fix,
		})
	}

	for _, doc := range splitYAMLDocs(content) {
		analyzeFluxDoc(doc, emit)
	}

	sortFindings(findings)
	score := computeScore(file, findings)
	return Result{
		FilesScanned: 1,
		Findings:     findings,
		Scores:       []FileScore{score},
	}
}

func splitYAMLDocs(content string) []yamlDoc {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	var docs []yamlDoc
	cur := yamlDoc{startLine: 1}
	for i, l := range lines {
		if strings.TrimSpace(l) == "---" {
			if len(cur.lines) > 0 {
				docs = append(docs, cur)
			}
			cur = yamlDoc{startLine: i + 2}
			continue
		}
		cur.lines = append(cur.lines, l)
	}
	if len(cur.lines) > 0 {
		docs = append(docs, cur)
	}
	return docs
}

func analyzeFluxDoc(doc yamlDoc, emit func(string, int, string, string)) {
	apiVersion := ""
	apiLine := doc.startLine
	kind := ""
	name := ""
	inMetadata := false

	for idx, raw := range doc.lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := countLeadingSpaces(raw)
		low := strings.ToLower(trimmed)
		if indent == 0 {
			inMetadata = strings.HasPrefix(low, "metadata:")
			if strings.HasPrefix(low, "apiversion:") {
				apiVersion = strings.Trim(strings.TrimSpace(trimmed[len("apiVersion:"):]), `"'`)
				apiLine = doc.startLine + idx
			}
			if strings.HasPrefix(low, "kind:") {
				kind = strings.Trim(strings.TrimSpace(trimmed[len("kind:"):]), `"'`)
			}
		} else if inMetadata && indent == 2 && strings.HasPrefix(low, "name:") && name == "" {
			name = strings.Trim(strings.TrimSpace(trimmed[len("name:"):]), `"'`)
		}
	}

	if !strings.Contains(strings.ToLower(apiVersion), ".toolkit.fluxcd.io/") {
		return
	}

	resLabel := kind
	if name != "" {
		resLabel = kind + "/" + name
	}

	// FX014: Deprecated beta API versions
	if strings.Contains(apiVersion, "beta") {
		emit("FX014", apiLine, resLabel, fmt.Sprintf("%s uses deprecated beta API %q (migrate to GA `v1`/`v2`)", resLabel, apiVersion))
	}

	hasServiceAccount := false
	hasVerify := false
	hasTimeout := false
	hasWaitOrHealth := false
	hasRemediation := false
	inValues := false

	for idx, raw := range doc.lines {
		lineNo := doc.startLine + idx
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := countLeadingSpaces(raw)
		low := strings.ToLower(trimmed)

		if indent == 2 && strings.HasPrefix(low, "values:") {
			inValues = true
			continue
		} else if indent <= 2 && strings.Contains(low, ":") {
			inValues = false
		}

		// FX001: insecure: true
		if strings.HasPrefix(low, "insecure:") && strings.Contains(low, "true") {
			emit("FX001", lineNo, resLabel, fmt.Sprintf("%s sets `insecure: true` disabling TLS verification", resLabel))
		}

		// FX002: track serviceAccountName
		if strings.HasPrefix(low, "serviceaccountname:") {
			val := strings.Trim(strings.TrimSpace(trimmed[len("serviceAccountName:"):]), `"'`)
			if val != "" {
				hasServiceAccount = true
			}
		}

		// FX003: Hardcoded secret in HelmRelease values or URL userinfo
		if inValues {
			if m := secretKVRe.FindStringSubmatch(raw); m != nil {
				key := m[1]
				val := m[2]
				if !strings.HasPrefix(val, "$") && !strings.Contains(val, "{{") && !strings.HasSuffix(strings.ToLower(key), "ref") && !strings.HasSuffix(strings.ToLower(key), "name") && strings.ToLower(val) != "true" && strings.ToLower(val) != "false" {
					emit("FX003", lineNo, resLabel, fmt.Sprintf("%s hardcodes credential %q in `spec.values`", resLabel, key))
				}
			}
		}
		if strings.HasPrefix(low, "url:") && strings.Contains(raw, "://") && strings.Contains(raw, "@") && !strings.HasPrefix(strings.TrimSpace(strings.TrimPrefix(low, "url:")), "ssh://") && !strings.Contains(raw, "git@") {
			emit("FX003", lineNo, resLabel, fmt.Sprintf("%s embeds credentials in source `url`", resLabel))
		}

		// FX004: Plaintext http:// source URL
		if strings.HasPrefix(low, "url:") && strings.Contains(low, "http://") {
			emit("FX004", lineNo, resLabel, fmt.Sprintf("%s uses plaintext `http://` source URL (`%s`)", resLabel, trimmed))
		}

		// FX005: Mutable ref branch/tag
		if strings.HasPrefix(low, "branch:") {
			val := strings.ToLower(strings.Trim(strings.TrimSpace(trimmed[len("branch:"):]), `"'`))
			if val == "main" || val == "master" || val == "develop" || val == "head" {
				emit("FX005", lineNo, resLabel, fmt.Sprintf("%s tracks mutable `branch: %s` instead of pinned tag/semver/commit", resLabel, val))
			}
		}
		if strings.HasPrefix(low, "tag:") {
			val := strings.ToLower(strings.Trim(strings.TrimSpace(trimmed[len("tag:"):]), `"'`))
			if val == "latest" || val == "main" || val == "master" {
				emit("FX005", lineNo, resLabel, fmt.Sprintf("%s tracks mutable OCI `tag: %s`", resLabel, val))
			}
		}

		// FX006: Track verify:
		if strings.HasPrefix(low, "verify:") {
			hasVerify = true
		}

		// FX007: HelmRepository passCredentials: true
		if strings.HasPrefix(low, "passcredentials:") && strings.Contains(low, "true") {
			emit("FX007", lineNo, resLabel, fmt.Sprintf("%s enables `passCredentials: true`", resLabel))
		}

		// FX008: Kustomization force: true or prune: false
		if kind == "Kustomization" {
			if strings.HasPrefix(low, "force:") && strings.Contains(low, "true") {
				emit("FX008", lineNo, resLabel, fmt.Sprintf("%s enables destructive `force: true` recreation", resLabel))
			}
			if strings.HasPrefix(low, "prune:") && strings.Contains(low, "false") {
				emit("FX008", lineNo, resLabel, fmt.Sprintf("%s sets `prune: false` (deleted manifests remain orphaned)", resLabel))
			}
		}

		// FX009: HelmRelease remediation
		if strings.HasPrefix(low, "remediation:") {
			hasRemediation = true
		}

		// FX010: timeout
		if strings.HasPrefix(low, "timeout:") {
			hasTimeout = true
		}

		// FX011: wait / healthChecks
		if (strings.HasPrefix(low, "wait:") && strings.Contains(low, "true")) || strings.HasPrefix(low, "healthchecks:") {
			hasWaitOrHealth = true
		}

		// FX012: suspend: true
		if strings.HasPrefix(low, "suspend:") && strings.Contains(low, "true") {
			emit("FX012", lineNo, resLabel, fmt.Sprintf("%s commits `suspend: true` halting GitOps reconciliation", resLabel))
		}

		// FX013: Sub-minute interval (< 60s)
		if strings.HasPrefix(low, "interval:") {
			val := strings.ToLower(strings.Trim(strings.TrimSpace(trimmed[len("interval:"):]), `"'`))
			if m := subMinIntRe.FindStringSubmatch(val); m != nil {
				if secs, err := strconv.Atoi(m[1]); err == nil && secs > 0 && secs < 60 {
					emit("FX013", lineNo, resLabel, fmt.Sprintf("%s sets aggressive sub-minute `interval: %s`", resLabel, val))
				}
			}
		}
	}

	switch kind {
	case "Kustomization":
		if !hasServiceAccount {
			emit("FX002", doc.startLine, resLabel, fmt.Sprintf("%s omits `spec.serviceAccountName` (reconciles as controller cluster-admin)", resLabel))
		}
		if !hasTimeout {
			emit("FX010", doc.startLine, resLabel, fmt.Sprintf("%s omits `spec.timeout`", resLabel))
		}
		if !hasWaitOrHealth {
			emit("FX011", doc.startLine, resLabel, fmt.Sprintf("%s omits `spec.wait: true` and `spec.healthChecks`", resLabel))
		}
	case "HelmRelease":
		if !hasServiceAccount {
			emit("FX002", doc.startLine, resLabel, fmt.Sprintf("%s omits `spec.serviceAccountName` (reconciles as controller cluster-admin)", resLabel))
		}
		if !hasRemediation {
			emit("FX009", doc.startLine, resLabel, fmt.Sprintf("%s omits `upgrade.remediation` rollback policy", resLabel))
		}
		if !hasTimeout {
			emit("FX010", doc.startLine, resLabel, fmt.Sprintf("%s omits `spec.timeout`", resLabel))
		}
	case "GitRepository", "OCIRepository":
		if !hasVerify {
			emit("FX006", doc.startLine, resLabel, fmt.Sprintf("%s omits cryptographic `spec.verify` signature verification", resLabel))
		}
	}
}

func countLeadingSpaces(s string) int {
	n := 0
	for _, r := range s {
		if r == ' ' {
			n++
		} else if r == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

func parseIgnores(content string) (map[string]bool, map[int]map[string]bool) {
	fileIg := make(map[string]bool)
	lineIg := make(map[int]map[string]bool)
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for i, l := range lines {
		lineNo := i + 1
		if m := ignoreFileRe.FindStringSubmatch(l); m != nil {
			for _, id := range splitRuleIDs(m[1]) {
				fileIg[id] = true
			}
		} else if m := ignoreLineRe.FindStringSubmatch(l); m != nil {
			if lineIg[lineNo] == nil {
				lineIg[lineNo] = make(map[string]bool)
			}
			for _, id := range splitRuleIDs(m[1]) {
				lineIg[lineNo][id] = true
			}
		}
	}
	return fileIg, lineIg
}

func splitRuleIDs(raw string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		p := strings.ToUpper(strings.TrimSpace(part))
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func computeScore(file string, findings []Finding) FileScore {
	score := 100
	seen := make(map[string]int)
	for _, f := range findings {
		seen[f.RuleID]++
		if seen[f.RuleID] > 2 {
			continue
		}
		switch f.Severity {
		case SeverityCritical:
			score -= 20
		case SeverityHigh:
			score -= 10
		case SeverityMedium:
			score -= 5
		case SeverityLow:
			score -= 2
		}
	}
	if score < 0 {
		score = 0
	}
	grade := "HARDENED"
	switch {
	case score < 40:
		grade = "CRITICAL"
	case score < 70:
		grade = "WEAK"
	case score < 90:
		grade = "MODERATE"
	}
	return FileScore{
		File:     file,
		Score:    score,
		Grade:    grade,
		Findings: len(findings),
	}
}

func sortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		ri := SeverityRank(findings[i].Severity)
		rj := SeverityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].RuleID < findings[j].RuleID
	})
}
