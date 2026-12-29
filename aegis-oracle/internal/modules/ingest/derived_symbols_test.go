package ingest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSymbolsFromTextKeepsCodeNamesNotWords(t *testing.T) {
	got := symbolsFromText("Command injection via `_.template`'s `variable` option. `yaml.load()` and " +
		"`FullLoader` are unsafe; call safe_load() instead. Set `true` to disable.")
	want := "_.template,yaml.load,FullLoader,safe_load"
	if strings.Join(got, ",") != want {
		t.Fatalf("got %v want %s", got, want)
	}
}

const templatePatch = `From 0123456789abcdef Mon Sep 17 00:00:00 2001
From: Dev <dev@example.com>
Date: Wed, 17 Feb 2021 12:33:19 +0100
Subject: [PATCH] Prevent command injection through ` + "`_.template`" + `'s
 ` + "`variable`" + ` option

---
 lib/template.js | 5 +++++
 test/template.test.js | 3 +++
diff --git a/lib/template.js b/lib/template.js
@@ -10,6 +10,9 @@ function template(string, options) {
       if (!variable) {
+      else if (reForbidden.test(variable)) {
+        throw new Error(INVALID);
+      }
@@ -40,3 +43,4 @@
+function assertIdentifier(name) {
diff --git a/test/template.test.js b/test/template.test.js
@@ -1,3 +1,6 @@ function shouldNotCount() {
+function testHelper() {
`

func TestSymbolsFromPatchReadsMessageAndChangedDefinitions(t *testing.T) {
	msg, code := symbolsFromPatch(templatePatch)
	if strings.Join(msg, ",") != "_.template" {
		t.Fatalf("message: %v", msg)
	}
	if strings.Join(code, ",") != "template,assertIdentifier" {
		t.Fatalf("code (tests must be ignored): %v", code)
	}
}

func TestSymbolsFromPatchPythonAndGo(t *testing.T) {
	patch := "Subject: [PATCH] fix\n---\ndiff --git a/lib/yaml/constructor.py b/lib/yaml/constructor.py\n" +
		"@@ -722,6 +722,6 @@ class UnsafeConstructor(FullConstructor):\n-    def find_python_name(self, name, mark):\n" +
		"diff --git a/pkg/parse.go b/pkg/parse.go\n@@ -1,3 +1,4 @@\n+func (t Tag) Parse(s string) error {\n"
	_, code := symbolsFromPatch(patch)
	if strings.Join(code, ",") != "find_python_name,Parse" {
		t.Fatalf("got %v", code)
	}
}

func TestFetchAffectedAddsDerivedNamesOnlyWithoutACuratedList(t *testing.T) {
	patches := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch strings.TrimPrefix(r.URL.Path, "/") {
		case "CVE-2021-23337":
			w.Write([]byte(`{"id":"CVE-2021-23337","aliases":["GHSA-35jh-r3h4-6jhm"]}`))
		case "GHSA-35jh-r3h4-6jhm":
			w.Write([]byte(`{"id":"GHSA-35jh-r3h4-6jhm","details":"Command injection via the template function.",
				"references":[{"type":"WEB","url":"https://github.com/lodash/lodash/commit/3469357cff396a26c363f8c1b5a91dde28ba4b1c"},
				              {"type":"WEB","url":"https://example.com/not-a-commit"}],
				"affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}`))
		case "patch":
			patches++
			w.Write([]byte(templatePatch))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := &OSVClient{httpClient: srv.Client(), baseURL: srv.URL, patchURL: func(string) string { return srv.URL + "/patch" }}

	pkgs, _, err := c.FetchAffected(context.Background(), "CVE-2021-23337")
	if err != nil || len(pkgs) != 1 {
		t.Fatalf("pkgs=%+v err=%v", pkgs, err)
	}
	if patches != 1 || len(pkgs[0].Symbols) != 2 {
		t.Fatalf("patches=%d symbols=%+v", patches, pkgs[0].Symbols)
	}
	if text := pkgs[0].Symbols[0]; text.Source != SymbolSourceText || strings.Join(text.Symbols, ",") != "template" {
		t.Fatalf("prose: %+v", text)
	}
	s := pkgs[0].Symbols[1]
	if s.Source != SymbolSourceCommit || strings.Join(s.Symbols, ",") != "_.template,template,assertIdentifier" ||
		!strings.HasSuffix(s.Reference, "3469357cff396a26c363f8c1b5a91dde28ba4b1c") {
		t.Fatalf("%+v", s)
	}
}

func TestSymbolsFromProseThatNamesFunctions(t *testing.T) {
	got := symbolsFromText("PyYAML is vulnerable when processing untrusted YAML through the full_load method " +
		"or with the FullLoader loader. The vulnerable function is reached from any callback function.")
	if strings.Join(got, ",") != "full_load" {
		t.Fatalf("got %v", got)
	}
	got = symbolsFromText("Prototype pollution in the zipObjectDeep function and in method set.")
	if strings.Join(got, ",") != "zipObjectDeep,set" {
		t.Fatalf("got %v", got)
	}
}
