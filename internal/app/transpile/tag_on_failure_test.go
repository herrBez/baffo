package transpile

import (
	"reflect"
	"testing"

	config "github.com/herrBez/baffo"
	ast "github.com/herrBez/baffo/ast"
)

func parseTagOnFailureTestPlugin(t *testing.T, input string) ast.Plugin {
	t.Helper()

	parsed, err := config.Parse("test.conf", []byte(input))
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}

	cfg, ok := parsed.(ast.Config)
	if !ok {
		t.Fatalf("expected ast.Config, got %T", parsed)
	}
	if len(cfg.Filter) != 1 || len(cfg.Filter[0].BranchOrPlugins) != 1 {
		t.Fatalf("expected one filter plugin, got %#v", cfg.Filter)
	}

	plugin, ok := cfg.Filter[0].BranchOrPlugins[0].(ast.Plugin)
	if !ok {
		t.Fatalf("expected ast.Plugin, got %T", cfg.Filter[0].BranchOrPlugins[0])
	}
	return plugin
}

func TestCustomTagOnFailureIsPreserved(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		handler TranspileProcessor
	}{
		{
			name:    "date",
			input:   `filter { date { match => ["message", "ISO8601"] tag_on_failure => ["custom_failure"] } }`,
			handler: DealWithDate,
		},
		{
			name:    "geoip",
			input:   `filter { geoip { source => "message" fields => ["city"] tag_on_failure => ["custom_failure"] } }`,
			handler: DealWithGeoIP,
		},
		{
			name:    "grok",
			input:   `filter { grok { match => ["message", "%{WORD:word}"] tag_on_failure => ["custom_failure"] } }`,
			handler: DealWithGrok,
		},
		{
			name:    "urldecode",
			input:   `filter { urldecode { field => "message" tag_on_failure => ["custom_failure"] } }`,
			handler: DealWithURLDecode,
		},
		{
			name:    "kv",
			input:   `filter { kv { source => "message" tag_on_failure => ["custom_failure"] } }`,
			handler: DealWithKV,
		},
		{
			name:    "json",
			input:   `filter { json { source => "message" tag_on_failure => ["custom_failure"] } }`,
			handler: DealWithJSON,
		},
		{
			name:    "dissect",
			input:   `filter { dissect { mapping => ["message", "%{word}"] tag_on_failure => ["custom_failure"] } }`,
			handler: DealWithDissect,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plugin := parseTagOnFailureTestPlugin(t, tt.input)
			_, onFailure := tt.handler(plugin, "test-id", Transpile{deal_with_error_locally: true})

			if len(onFailure) != 1 {
				t.Fatalf("expected one custom failure processor, got %d: %#v", len(onFailure), onFailure)
			}

			appendProcessor, ok := onFailure[0].(AppendProcessor)
			if !ok {
				t.Fatalf("expected AppendProcessor, got %T", onFailure[0])
			}
			if appendProcessor.Field != "tags" {
				t.Errorf("expected tags field, got %q", appendProcessor.Field)
			}

			want := []string{"custom_failure"}
			if !reflect.DeepEqual(appendProcessor.Value, want) {
				t.Errorf("expected custom failure tags %v, got %v", want, appendProcessor.Value)
			}
		})
	}
}

func TestDefaultTagOnFailure(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		handler TranspileProcessor
		wantTag string
	}{
		{
			name:    "date",
			input:   `filter { date { match => ["message", "ISO8601"] } }`,
			handler: DealWithDate,
			wantTag: "_dateparsefailure",
		},
		{
			name:    "geoip",
			input:   `filter { geoip { source => "message" fields => ["city"] } }`,
			handler: DealWithGeoIP,
			wantTag: "_geoip_lookup_failure",
		},
		{
			name:    "grok",
			input:   `filter { grok { match => ["message", "%{WORD:word}"] } }`,
			handler: DealWithGrok,
			wantTag: "_grokparsefailure",
		},
		{
			name:    "urldecode",
			input:   `filter { urldecode { field => "message" } }`,
			handler: DealWithURLDecode,
			wantTag: "_urldecodefailure",
		},
		{
			name:    "kv",
			input:   `filter { kv { source => "message" } }`,
			handler: DealWithKV,
			wantTag: "_kv_filter_error",
		},
		{
			name:    "json",
			input:   `filter { json { source => "message" } }`,
			handler: DealWithJSON,
			wantTag: "_jsonparsefailure",
		},
		{
			name:    "dissect",
			input:   `filter { dissect { mapping => ["message", "%{word}"] } }`,
			handler: DealWithDissect,
			wantTag: "_dissectfailure",
		},
		{
			name:    "mutate",
			input:   `filter { mutate { rename => { "foo" => "bar" } } }`,
			handler: DealWithMutate,
			wantTag: "_mutate_error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plugin := parseTagOnFailureTestPlugin(t, tt.input)
			_, onFailure := tt.handler(plugin, "test-id", Transpile{deal_with_error_locally: true})

			if len(onFailure) != 1 {
				t.Fatalf("expected one default failure processor, got %d: %#v", len(onFailure), onFailure)
			}

			appendProcessor, ok := onFailure[0].(AppendProcessor)
			if !ok {
				t.Fatalf("expected AppendProcessor, got %T", onFailure[0])
			}
			if appendProcessor.Field != "tags" {
				t.Errorf("expected tags field, got %q", appendProcessor.Field)
			}

			want := []string{tt.wantTag}
			if !reflect.DeepEqual(appendProcessor.Value, want) {
				t.Errorf("expected default failure tags %v, got %v", want, appendProcessor.Value)
			}
		})
	}
}
