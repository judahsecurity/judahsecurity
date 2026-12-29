package ingest

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/your-org/aegis-oracle/pkg/schema"
)

// Names of vulnerable functions derived from an advisory's prose and its fix
// commit, for advisories whose database lists none. Derived names can be
// incomplete (a fix may change an internal helper; prose may name one entry
// point), so consumers may use them to show a call, never to rule one out.

const (
	SymbolSourceText   = "advisory_text"
	SymbolSourceCommit = "fix_commit"
	maxDerivedSymbols  = 20
	maxFixCommits      = 3
	maxPatchBytes      = 2 << 20
)

var (
	backticked = regexp.MustCompile("`([^`\\n]{2,80})`")
	callLike   = regexp.MustCompile(`\b([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\(\)`)
	identLike  = regexp.MustCompile(`^[A-Za-z_$][\w$]*(?:(?:\.|::)[A-Za-z_$][\w$]*)*(?:\(\))?$`)
	// "the full_load method", "function parseQuery": prose that says it is naming code.
	namedBefore = regexp.MustCompile(`\b([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s+(?:function|method)s?\b`)
	namedAfter  = regexp.MustCompile(`\b(?:function|method)\s+([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\b`)
	commitURL   = regexp.MustCompile(`^https://github\.com/[\w.-]+/[\w.-]+/(?:commit/[0-9a-f]{7,40}|pull/\d+)$`)
	// Definitions on changed lines or in hunk headers, per common language.
	definition = []*regexp.Regexp{
		regexp.MustCompile(`\bfunction\s+([A-Za-z_$][\w$]*)\s*\(`),                  // JS function
		regexp.MustCompile(`\b([A-Za-z_$][\w$]*)\s*[:=]\s*(?:async\s+)?function\b`), // JS assigned function
		regexp.MustCompile(`^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(`),            // Python, Ruby
		regexp.MustCompile(`^\s*def\s+(?:self\.)?([A-Za-z_]\w*[?!]?)`),              // Ruby
		regexp.MustCompile(`^func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(`),          // Go
		regexp.MustCompile(`\bfn\s+([A-Za-z_]\w*)\s*[<(]`),                          // Rust
	}
	testPath = regexp.MustCompile(`(^|/)(tests?|__tests__|specs?|testdata|fixtures)/|(_test\.go|\.(test|spec)\.[cm]?[jt]sx?|test_[^/]*\.py)$`)
	// Plain words that show up in backticks but are not code entry points.
	stopWords = map[string]bool{"true": true, "false": true, "null": true, "undefined": true, "none": true,
		"string": true, "object": true, "array": true, "function": true, "options": true, "option": true,
		// Words prose puts before "function"/"method" that are not names.
		"the": true, "a": true, "an": true, "this": true, "that": true, "these": true, "any": true, "each": true,
		"vulnerable": true, "affected": true, "same": true, "following": true, "internal": true, "helper": true,
		"callback": true, "handler": true, "custom": true, "user": true, "main": true, "public": true,
		"private": true, "static": true, "async": true, "new": true, "default": true, "hash": true, "is": true,
		"in": true, "of": true, "to": true, "by": true, "via": true, "and": true, "or": true}
)

// symbolsFromText extracts code-like names: backticked identifiers that
// carry a dot, a call, an underscore or a capital (not plain words), and
// name() mentions.
func symbolsFromText(text string) []string {
	var out []string
	add := func(s string) {
		s = strings.TrimSuffix(strings.TrimSpace(s), "()")
		if s == "" || stopWords[strings.ToLower(s)] || !identLike.MatchString(s) {
			return
		}
		plain := !strings.ContainsAny(s, "._:") && strings.ToLower(s) == s
		if plain {
			return // `variable`, `template`: too likely to be an option or a word
		}
		out = appendUnique(out, s)
	}
	for _, m := range backticked.FindAllStringSubmatch(text, -1) {
		add(m[1])
	}
	for _, m := range callLike.FindAllStringSubmatch(text, -1) {
		out = appendUnique(out, m[1])
	}
	for _, re := range []*regexp.Regexp{namedBefore, namedAfter} {
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			if !stopWords[strings.ToLower(m[1])] && len(m[1]) > 2 {
				out = appendUnique(out, m[1]) // the prose says it names code, so plain words count
			}
		}
	}
	if len(out) > maxDerivedSymbols {
		out = out[:maxDerivedSymbols]
	}
	return out
}

// symbolsFromPatch reads a git patch (as GitHub serves .patch): names in the
// commit message, and functions defined on changed lines or named in hunk
// headers of non-test files.
func symbolsFromPatch(patch string) (fromMessage, fromCode []string) {
	var message strings.Builder
	inMessage, file := true, ""
	scanner := bufio.NewScanner(strings.NewReader(patch))
	scanner.Buffer(make([]byte, 1<<20), 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case strings.HasPrefix(line, "diff --git "):
			inMessage = false
			parts := strings.Fields(line)
			file = strings.TrimPrefix(parts[len(parts)-1], "b/")
			continue
		case inMessage:
			if strings.HasPrefix(line, "Subject: ") || (!strings.HasPrefix(line, "From") && !strings.HasPrefix(line, "Date:")) {
				message.WriteString(strings.TrimPrefix(line, "Subject: ") + "\n")
			}
			continue
		}
		if file == "" || testPath.MatchString(file) {
			continue
		}
		code := ""
		switch {
		case strings.HasPrefix(line, "@@"):
			if i := strings.LastIndex(line, "@@"); i > 1 {
				code = line[i+2:]
			}
		case (strings.HasPrefix(line, "+") || strings.HasPrefix(line, "-")) && !strings.HasPrefix(line, "+++") && !strings.HasPrefix(line, "---"):
			code = line[1:]
		}
		for _, re := range definition {
			if m := re.FindStringSubmatch(code); m != nil && !stopWords[strings.ToLower(m[1])] {
				fromCode = appendUnique(fromCode, m[1])
			}
		}
	}
	fromMessage = symbolsFromText(message.String())
	if len(fromCode) > maxDerivedSymbols {
		fromCode = fromCode[:maxDerivedSymbols]
	}
	return fromMessage, fromCode
}

// derivedSymbols collects names from the record's prose and up to three
// linked fix commits or pull requests on GitHub.
func (c *OSVClient) derivedSymbols(ctx context.Context, rec *osvRecord) []schema.AffectedSymbol {
	var out []schema.AffectedSymbol
	if names := symbolsFromText(rec.Summary + "\n" + rec.Details); len(names) > 0 {
		out = append(out, schema.AffectedSymbol{Symbols: names, Source: SymbolSourceText, Reference: rec.ID})
	}
	fetched := 0
	for _, ref := range rec.References {
		url := strings.TrimRight(strings.TrimSpace(ref.URL), "/")
		if fetched >= maxFixCommits || !commitURL.MatchString(url) {
			continue
		}
		fetched++
		patch, err := c.fetchPatch(ctx, url+".patch")
		if err != nil {
			continue
		}
		msg, code := symbolsFromPatch(patch)
		if names := mergeNames(msg, code); len(names) > 0 {
			out = append(out, schema.AffectedSymbol{Symbols: names, Source: SymbolSourceCommit, Reference: url})
		}
	}
	return out
}

func mergeNames(lists ...[]string) []string {
	var out []string
	for _, l := range lists {
		for _, v := range l {
			out = appendUnique(out, v)
		}
	}
	if len(out) > maxDerivedSymbols {
		out = out[:maxDerivedSymbols]
	}
	return out
}

func (c *OSVClient) fetchPatch(ctx context.Context, url string) (string, error) {
	if c.patchURL != nil {
		url = c.patchURL(url)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "aegis-oracle/1.0")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("patch %s: status %d", url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPatchBytes))
	return string(body), err
}
