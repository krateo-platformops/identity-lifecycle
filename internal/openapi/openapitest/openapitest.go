// Package openapitest compares a service's OpenAPI document with the service: its routes, the Go
// types of its bodies, the answers its handlers give, and what a public document must not say. Only
// tests import it. Every comparison returns what differs, so that a test can show on a changed copy
// that it does find a difference.
package openapitest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

var methods = []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}

// A Doc is a parsed document.
type Doc struct {
	Raw  []byte
	root map[string]any
}

// Load parses a document. A fresh Doc each time: a test may change its Root.
func Load(raw []byte) (*Doc, error) {
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("the document is not an object")
	}
	return &Doc{Raw: raw, root: m}, nil
}

// Root is the parsed document.
func (d *Doc) Root() map[string]any { return d.root }

func obj(v any) map[string]any { m, _ := v.(map[string]any); return m }

func text(v any) string { s, _ := v.(string); return s }

func strs(v any) []string {
	l, _ := v.([]any)
	out := make([]string, 0, len(l))
	for _, x := range l {
		out = append(out, fmt.Sprint(x))
	}
	return out
}

func keys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Paths is the document's paths object.
func (d *Doc) Paths() map[string]any { return obj(d.root["paths"]) }

// Schemas is the document's component schemas.
func (d *Doc) Schemas() map[string]any { return obj(obj(d.root["components"])["schemas"]) }

// Operations are the document's operations, "GET /path", sorted.
func (d *Doc) Operations() []string {
	var out []string
	for p, item := range d.Paths() {
		for _, m := range methods {
			if _, ok := obj(item)[m]; ok {
				out = append(out, strings.ToUpper(m)+" "+p)
			}
		}
	}
	sort.Strings(out)
	return out
}

// Operation is the operation of a method and a path template, nil when there is none.
func (d *Doc) Operation(method, path string) map[string]any {
	return obj(obj(d.Paths()[path])[strings.ToLower(method)])
}

// CompareRoutes compares the service's routes ("GET /path") with the document's operations, both
// ways. No route at all is a difference: a comparison of two empty lists proves nothing.
func (d *Doc) CompareRoutes(routes []string) []string {
	ops := d.Operations()
	var out []string
	if len(routes) == 0 {
		out = append(out, "no route was found in the service")
	}
	if len(ops) == 0 {
		out = append(out, "the document has no operation")
	}
	for _, r := range routes {
		if !slices.Contains(ops, r) {
			out = append(out, "route without an entry: "+r)
		}
	}
	for _, o := range ops {
		if !slices.Contains(routes, o) {
			out = append(out, "entry without a route: "+o)
		}
	}
	sort.Strings(out)
	return out
}

// A Binding ties a component schema to what the service reads or writes.
type Binding struct {
	// Type is a zero value of the Go type; nil when the body has no Go type (give Properties).
	Type any
	// Request: which properties are required is not in the type; the test asks the handler.
	Request bool
	// Undocumented are fields of the type that are not part of the documented interface.
	Undocumented []string
	// Properties and PropertyType describe a body without a Go type.
	Properties   []string
	PropertyType []string
}

type field struct {
	t         reflect.Type
	omitempty bool
}

func fields(t reflect.Type) map[string]field {
	out := map[string]field{}
	for _, f := range reflect.VisibleFields(t) {
		if f.Anonymous || !f.IsExported() {
			continue
		}
		name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}
		if name == "" {
			name = f.Name
		}
		out[name] = field{f.Type, strings.Contains(opts, "omitempty")}
	}
	return out
}

// CompareTypes compares every component schema with its binding: names, required, types. A schema
// without a binding, and a binding without a schema, are differences.
func (d *Doc) CompareTypes(bindings map[string]Binding) []string {
	var out []string
	schemas := d.Schemas()
	if len(bindings) == 0 || len(schemas) == 0 {
		return []string{"nothing to compare"}
	}
	for name := range schemas {
		if _, ok := bindings[name]; !ok {
			out = append(out, name+": a schema that is compared with no type")
		}
	}
	for name, b := range bindings {
		s := obj(schemas[name])
		if s == nil {
			out = append(out, name+": no such schema")
			continue
		}
		if s["type"] != "object" {
			out = append(out, name+": not an object")
		}
		props := obj(s["properties"])
		if b.Type == nil {
			want := slices.Clone(b.Properties)
			sort.Strings(want)
			if !slices.Equal(want, keys(props)) {
				out = append(out, fmt.Sprintf("%s: properties %v, the service reads %v", name, keys(props), want))
			}
			for p, ps := range props {
				if got := strs(obj(ps)["type"]); !slices.Equal(got, b.PropertyType) {
					out = append(out, fmt.Sprintf("%s.%s: type %v, want %v", name, p, got, b.PropertyType))
				}
			}
			continue
		}
		fs := fields(reflect.TypeOf(b.Type))
		for _, u := range b.Undocumented {
			if _, ok := fs[u]; !ok {
				out = append(out, name+"."+u+": excepted, but the type has no such field")
			}
			delete(fs, u)
		}
		var names, required []string
		for n, f := range fs {
			names = append(names, n)
			if !f.omitempty {
				required = append(required, n)
			}
		}
		sort.Strings(names)
		sort.Strings(required)
		if !slices.Equal(names, keys(props)) {
			out = append(out, fmt.Sprintf("%s: properties %v, the type has %v", name, keys(props), names))
		}
		for _, r := range strs(s["required"]) {
			if _, ok := props[r]; !ok {
				out = append(out, name+": requires "+r+", which it does not describe")
			}
		}
		if got := strs(s["required"]); !b.Request {
			sort.Strings(got)
			if !slices.Equal(got, required) {
				out = append(out, fmt.Sprintf("%s: required %v, the type always writes %v", name, got, required))
			}
		}
		for n, f := range fs {
			if p := obj(props[n]); p != nil {
				out = append(out, compareType(name+"."+n, p, f.t, bindings)...)
			}
		}
	}
	sort.Strings(out)
	return out
}

func compareType(at string, s map[string]any, t reflect.Type, bindings map[string]Binding) []string {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if ref := text(s["$ref"]); ref != "" {
		name := strings.TrimPrefix(ref, "#/components/schemas/")
		b, ok := bindings[name]
		if !ok || b.Type == nil || reflect.TypeOf(b.Type) != t {
			return []string{fmt.Sprintf("%s: refers to %s, the field is a %s", at, name, t)}
		}
		return nil
	}
	if t == reflect.TypeFor[time.Time]() {
		if text(s["type"]) != "string" || text(s["format"]) != "date-time" {
			return []string{fmt.Sprintf("%s: type %v format %v, the field is a time", at, s["type"], s["format"])}
		}
		return nil
	}
	var want string
	switch t.Kind() {
	case reflect.String:
		want = "string"
	case reflect.Int, reflect.Int32, reflect.Int64:
		want = "integer"
	case reflect.Bool:
		want = "boolean"
	case reflect.Slice:
		want = "array"
	case reflect.Map:
		want = "object"
	default:
		return []string{fmt.Sprintf("%s: a %s needs a $ref", at, t)}
	}
	if text(s["type"]) != want {
		return []string{fmt.Sprintf("%s: type %v, the field is a %s", at, s["type"], want)}
	}
	if want == "array" {
		return compareType(at+"[]", obj(s["items"]), t.Elem(), bindings)
	}
	return nil
}

// Enums are all enum lists of the component schemas, by "Schema.property" ("[]" for items), sorted.
func (d *Doc) Enums() map[string][]string {
	out := map[string][]string{}
	var walk func(at string, s map[string]any)
	walk = func(at string, s map[string]any) {
		if e, ok := s["enum"]; ok {
			v := strs(e)
			sort.Strings(v)
			out[at] = v
		}
		for n, p := range obj(s["properties"]) {
			walk(at+"."+n, obj(p))
		}
		if it := obj(s["items"]); it != nil {
			walk(at+"[]", it)
		}
	}
	for n, s := range d.Schemas() {
		walk(n, obj(s))
	}
	return out
}

// CompareEnums compares the document's enums with what the service can write, both ways.
func (d *Doc) CompareEnums(want map[string][]string) []string {
	got := d.Enums()
	var out []string
	for at, w := range want {
		w = slices.Clone(w)
		sort.Strings(w)
		w = slices.Compact(w)
		if !slices.Equal(got[at], w) {
			out = append(out, fmt.Sprintf("%s: enum %v, the service has %v", at, got[at], w))
		}
	}
	for at := range got {
		if _, ok := want[at]; !ok {
			out = append(out, at+": an enum that is compared with nothing")
		}
	}
	sort.Strings(out)
	return out
}

// Responses are the documented answers, "GET /path 200".
func (d *Doc) Responses() []string {
	var out []string
	for _, o := range d.Operations() {
		method, path, _ := strings.Cut(o, " ")
		for status := range obj(d.Operation(method, path)["responses"]) {
			out = append(out, o+" "+status)
		}
	}
	sort.Strings(out)
	return out
}

func (d *Doc) compile(name string, closed bool) (*jsonschema.Schema, error) {
	fresh, err := Load(d.Raw)
	if err != nil {
		return nil, err
	}
	// The document's own schemas, as they are now (a test may have changed them).
	raw, err := json.Marshal(d.root)
	if err != nil {
		return nil, err
	}
	if fresh, err = Load(raw); err != nil {
		return nil, err
	}
	if closed {
		// An answer must have nothing the document does not describe.
		for _, s := range fresh.Schemas() {
			if m := obj(s); m["properties"] != nil && m["additionalProperties"] == nil {
				m["additionalProperties"] = false
			}
		}
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	const at = "https://document.invalid/openapi.json"
	if err := c.AddResource(at, fresh.root); err != nil {
		return nil, err
	}
	return c.Compile(at + "#/components/schemas/" + name)
}

// Check validates a body against a component schema. closed refuses properties the schema does not
// describe.
func (d *Doc) Check(name string, body []byte, closed bool) error {
	s, err := d.compile(name, closed)
	if err != nil {
		return fmt.Errorf("schema %s: %w", name, err)
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("not JSON: %w", err)
	}
	return s.Validate(v)
}

// CheckAnswer validates an answer a handler gave for the operation of method and path template.
func (d *Doc) CheckAnswer(method, path string, status int, contentType string, body []byte) error {
	op := d.Operation(method, path)
	if op == nil {
		return fmt.Errorf("%s %s is not documented", method, path)
	}
	r := obj(obj(op["responses"])[strconv.Itoa(status)])
	if r == nil {
		return fmt.Errorf("%s %s: the status %d is not documented (%s)", method, path, status, body)
	}
	content := obj(r["content"])
	if content == nil {
		if len(body) != 0 {
			return fmt.Errorf("%s %s %d: documented without a body, got %s", method, path, status, body)
		}
		return nil
	}
	if !strings.HasPrefix(contentType, "application/json") {
		return fmt.Errorf("%s %s %d: Content-Type %q", method, path, status, contentType)
	}
	schema := obj(obj(content["application/json"])["schema"])
	ref := text(schema["$ref"])
	if ref == "" {
		// Only the document itself is not described further.
		if !strings.HasSuffix(path, "/openapi.json") || !json.Valid(body) {
			return fmt.Errorf("%s %s %d: no schema", method, path, status)
		}
		return nil
	}
	if err := d.Check(strings.TrimPrefix(ref, "#/components/schemas/"), body, true); err != nil {
		return fmt.Errorf("%s %s %d: %w (%s)", method, path, status, err, body)
	}
	return nil
}

// A public document names no bound, and nothing about how a request is judged.
var forbiddenKeys = []string{"maxLength", "minLength", "maximum", "minimum", "exclusiveMaximum", "exclusiveMinimum", "pattern",
	"maxItems", "minItems", "maxProperties", "default", "example", "examples"}

// anywhere in the document.
var forbiddenAnywhere = regexp.MustCompile(`(?i)honeypot|captcha|website|throttl|abuse|https?://[^"]|@[a-z0-9.-]+\.[a-z]{2,}|\.svc\b`)

// in the sentences (titles, descriptions, summaries): the names of fields and codes are the wire's.
var forbiddenProse = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(limit(s|ed|ing)?|rates?|quota|cap|threshold|counter|counts?)\b`),
	regexp.MustCompile(`(?i)\b(\d+|one|few|per) (second|minute|hour|day)s?\b|\b(seconds|minutes|hours|days)\b|\bwait(s|ing)?\b|retry-after`),
	regexp.MustCompile(`(?i)\b(at most|at least|no more than|maximum|minimum|longer than|shorter than)\b|\d{2,}`),
	regexp.MustCompile(`(?i)\b(bots?|spam|fraud|attacks?|brute|replay(ed)?|protect(s|ion)?|timing)\b`),
	regexp.MustCompile(`(?i)\b(exists?|existing|registered|duplicate|unknown address|unknown name)\b`),
	regexp.MustCompile(`(?i)\b(derived?|generated from|slug|normali[sz]ed?|lower-?cased?|trimmed|hashed?)\b`),
	regexp.MustCompile(`(?i)\b(customers?|installations?|clusters?|host ?names?|hubspot)\b`),
}

// Forbidden is what the document says that a public document must not.
func (d *Doc) Forbidden() []string {
	var out []string
	raw, _ := json.Marshal(d.root)
	for _, m := range forbiddenAnywhere.FindAll(raw, -1) {
		out = append(out, "in the document: "+string(m))
	}
	var walk func(at string, v any)
	walk = func(at string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, c := range x {
				// Under "properties" and "schemas" the keys are names, not keywords.
				if !strings.HasSuffix(at, "/properties") && !strings.HasSuffix(at, "/schemas") {
					if slices.Contains(forbiddenKeys, k) {
						out = append(out, at+"/"+k+": a bound or an example")
					}
					if s, ok := c.(string); ok && (k == "description" || k == "summary" || k == "title") {
						for _, re := range forbiddenProse {
							if m := re.FindString(s); m != "" {
								out = append(out, fmt.Sprintf("%s/%s: says %q: %s", at, k, m, s))
							}
						}
					}
				}
				walk(at+"/"+k, c)
			}
		case []any:
			for i, c := range x {
				walk(at+"/"+strconv.Itoa(i), c)
			}
		}
	}
	walk("", d.root)
	sort.Strings(out)
	return out
}
