package transpile

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	config "github.com/herrBez/baffo"
	ast "github.com/herrBez/baffo/ast"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

func TestRunUnsupportedBooleanOperator(t *testing.T) {
	logger, level := log.Logger, zerolog.GlobalLevel()
	t.Cleanup(func() {
		log.Logger = logger
		zerolog.SetGlobalLevel(level)
	})

	for _, tc := range []struct {
		name, input, operator string
	}{
		{"xor", `filter { if [a] xor [b] { mutate { add_field => {"x" => "y"} } } }`, "xor"},
		{"nand", `filter { if [a] nand [b] { drop {} } }`, "nand"},
		{"group", `filter { if [a] and ([b] xor [c]) { drop {} } }`, "xor"},
		{"else if", `filter { if [a] {} else if !([b] nand [c]) { drop {} } }`, "nand"},
		{"nested", `filter { if [a] {} else { if [b] xor [c] { drop {} } } }`, "xor"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, fidelity := range []bool{true, false} {
				tr := Transpile{inline: true, fidelity: fidelity, threshold: 1, log_level: zerolog.ErrorLevel}
				err := tr.Run([]string{tc.input})
				want := fmt.Sprintf("unsupported boolean operator %q", tc.operator)
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("fidelity=%t: Run returned %v, want error containing %q", fidelity, err, want)
				}
			}
		})
	}

	t.Run("files", func(t *testing.T) {
		dir := t.TempDir()
		var files []string
		for _, op := range []string{"xor", "nand"} {
			path := filepath.Join(dir, op+".conf")
			input := fmt.Sprintf(`filter { if [a] %s [b] { drop {} } }`, op)
			if err := os.WriteFile(path, []byte(input), 0600); err != nil {
				t.Fatal(err)
			}
			files = append(files, path)
		}
		err := (Transpile{log_level: zerolog.ErrorLevel}).Run(files)
		for _, path := range files {
			if err == nil || !strings.Contains(err.Error(), path) {
				t.Errorf("Run returned %v, want error identifying %s", err, path)
			}
		}
	})
}

func TestConversionOfConditions(t *testing.T) {

	tt := []struct {
		name  string
		input ast.Condition
		want  string
	}{

		{
			name: "Empty Condition",
			input: ast.Condition{
				Expression: []ast.Expression{},
			},
			want: ``,
		},
		{
			name: "Field Exists",
			// [foo]
			input: ast.Condition{
				Expression: []ast.Expression{
					ast.NewRvalueExpression(
						ast.BooleanOperator{Op: ast.NoOperator},
						ast.NewSelector(
							[]ast.SelectorElement{
								ast.NewSelectorElement("foo"),
							},
						),
					),
				},
			},
			want: `ctx?.foo != null`,
		},
		{
			name: "Field equals value",
			want: `ctx?.foo == "foo"`,
			// [foo] == "foo"
			input: ast.Condition{
				Expression: []ast.Expression{
					ast.NewCompareExpression(
						ast.BooleanOperator{Op: ast.NoOperator},
						ast.NewSelector([]ast.SelectorElement{ast.NewSelectorElement("foo")}),
						ast.CompareOperator{Op: ast.Equal},
						ast.NewStringAttribute("foo", "foo", ast.DoubleQuoted),
					),
				},
			},
		},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			got, err := transpileCondition(tc.input)
			if err != nil {
				t.Fatalf("transpileCondition: %v", err)
			}

			if tc.want != got {
				t.Errorf("want %s, got %s", tc.want, got)
			}
		})
	}
}

// The function is called when converting selectors in if boolean expression
func TestToElasticPipelineSelectorConditionWithNullable(t *testing.T) {
	tt := []struct {
		name  string
		input string
		want  []string
	}{

		{
			name:  "Normal case",
			input: "[foo][bar]",
			want:  []string{`ctx?.foo?.bar`, `ctx.foo.bar`},
		},
		{
			name:  "Special fields with '@' cannot be converted with . syntax, they need to use square",
			input: "[@metadata][bar]",
			want:  []string{`ctx.getOrDefault('@metadata', null)?.bar`, `ctx['@metadata'].bar`},
		},
		{
			name:  "Fields without special symbols are converted with the same name",
			input: "A",
			want:  []string{`ctx?.A`, `ctx.A`},
		},
		{
			name:  "Fields with special symbols are converted with square syntax",
			input: "A@B",
			want:  []string{`ctx.getOrDefault('A@B', null)`, `ctx['A@B']`},
		},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			got := []string{
				toElasticPipelineSelectorWithNullable(tc.input, true),
				toElasticPipelineSelectorWithNullable(tc.input, false),
			}

			if tc.want[0] != got[0] {
				t.Errorf("Nullable: want \"%s\", got \"%s\"", tc.want[0], got[0])
			}
			if tc.want[1] != got[1] {
				t.Errorf("Nullable False: want \"%s\", got \"%s\"", tc.want[1], got[1])
			}
		})
	}
}

func TestToElasticPipelineSelector(t *testing.T) {
	tt := []struct {
		name  string
		input string
		want  string
	}{

		{
			name:  "Normal case",
			input: "[foo][bar]",
			want:  `foo.bar`,
		},
		{
			name:  "At case",
			input: "[@metadata][test]",
			want:  `@metadata.test`,
		},
		{
			name:  "Without square brackets",
			input: "justafield",
			want:  `justafield`,
		},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			got := toElasticPipelineSelector(tc.input)
			if tc.want != got {
				t.Errorf("want \"%s\", got \"%s\"", tc.want, got)
			}
		})
	}
}

// Help function to guarantee that a function returning a value and an error, returns only the value
func dealWithError(i any, err error) any {
	if err == nil {
		return i
	}
	log.Panic().Msgf("Error: %v", err)
	return err
}

// Instead of writing the parse tree manually, we do the following:
// 1. Create a dummy filter
// 2. Parse the dummy configuration
// 3. Extract the condition
func extractCondition(s string) ast.Condition {
	return dealWithError(config.Parse("fake", []byte(fmt.Sprintf("filter { if %s {} }", s)))).(ast.Config).Filter[0].BranchOrPlugins[0].(ast.Branch).IfBlock.Condition
}

func TestEndToEnd(t *testing.T) {
	tt := []struct {
		name  string
		input string
		want  string
	}{

		{
			name:  "Field does not exist",
			input: "![foo][bar]",
			want:  "ctx?.foo?.bar == null",
		},
		{
			name:  "Field equals string",
			input: `[test] == "45"`,
			want:  `ctx?.test == "45"`,
		},
		{
			name:  "Negation",
			input: "!(![test] or ![foo])",
			want:  "!(ctx?.test == null || ctx?.foo == null)",
		},
		{
			name:  "Grouped disjunction after and",
			input: `[a] and ([b] or [c])`,
			want:  `ctx?.a != null && (ctx?.b != null || ctx?.c != null)`,
		},
		{
			name:  "Grouped disjunction before and",
			input: `([a] or [b]) and [c]`,
			want:  `(ctx?.a != null || ctx?.b != null) && ctx?.c != null`,
		},
		{
			name:  "Negated group after and",
			input: `[a] and !([b] or [c])`,
			want:  `ctx?.a != null && !(ctx?.b != null || ctx?.c != null)`,
		},
		{
			name:  "Not in after or",
			input: `[a] or [b] not in ["n", "m"]`,
			want:  `ctx?.a != null || !["n", "m"].contains(ctx?.b)`,
		},
		{
			name:  "Cond1 or cond2",
			input: `[abc] == "def" or [ghi]`,
			// Got: (ctx?.foo != null && ctx.foo == "foo") && ctx?.test != null && ctx.test
			want: `ctx?.abc == "def" || ctx?.ghi != null`,
		},
		{
			name:  "Field exist",
			input: `[test][bar]`,
			want:  `ctx?.test?.bar != null`,
		},
		{
			name:  "Field with special chars exist",
			input: `[@metadata][input]`,
			want:  `ctx.getOrDefault('@metadata', null)?.input != null`,
		},
		{
			name:  "Special Field exist",
			input: `[@metadata][input] != 'test'`,
			want:  `ctx.getOrDefault('@metadata', null)?.input != "test"`,
		},
		{
			name:  "Easy in",
			input: `[field] in ["a", "b", "c"]`,
			want:  `["a", "b", "c"].contains(ctx?.field)`,
		},
		{
			name:  "Easy not in",
			input: `[field] not in ["a", "b", "c"]`,
			want:  `!["a", "b", "c"].contains(ctx?.field)`,
		},
		{
			name:  "foo > 3",
			input: `[foo] > 3`,
			want:  `ctx?.foo > 3`,
		},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			got, err := transpileCondition(extractCondition(tc.input))
			if err != nil {
				t.Fatalf("transpileCondition: %v", err)
			}
			if tc.want != got {
				t.Errorf("want \"%s\", got \"%s\"", tc.want, got)
			}
		})
	}
}

func TestToElasticPipelineSelectorExpression(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		context     int
		expected    string
		expectMatch bool
	}{
		{
			name: "ProcessorContext simple field",

			input:       "foo_%{[bar]}",
			context:     ProcessorContext,
			expected:    "foo_{{{bar}}}",
			expectMatch: true,
		},
		{
			name:        "CidrContext field in middle",
			input:       "cidr_%{[baz]}_x",
			context:     CidrContext,
			expected:    "'cidr_' + $('baz', '') + '_x'",
			expectMatch: true,
		},
		{
			name:        "CidrContext field in middle",
			input:       "192.168.%{[pippo][puppo]}",
			context:     CidrContext,
			expected:    "'192.168.' + $('pippo.puppo', '')",
			expectMatch: true,
		},
		{
			name:        "CidrContext field in middle",
			input:       "168.%{[pippo][puppo]}.33",
			context:     CidrContext,
			expected:    "'168.' + $('pippo.puppo', '') + '.33'",
			expectMatch: true,
		},
		{
			name:        "CidrContext field in middle",
			input:       "192.168.1.33",
			context:     CidrContext,
			expected:    "192.168.1.33",
			expectMatch: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, matched := toElasticPipelineSelectorExpression(tt.input, tt.context)
			if got != tt.expected {
				t.Errorf("expected %q, got %q", tt.expected, got)
			}
			if matched != tt.expectMatch {
				t.Errorf("expected match=%v, got %v", tt.expectMatch, matched)
			}
		})
	}
}

func TestListUsedGrokPatterns(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []string
	}{
		{"no patterns", "plain text", []string{}},
		{"single pattern", "%{SYSLOG}", []string{"SYSLOG"}},
		{"pattern with field", "%{WORD:field}", []string{"WORD"}},
		{"multiple patterns", "%{WORD} %{NUM_BER}", []string{"WORD", "NUM_BER"}},
		{"pattern with convert", "%{IP:client:class}", []string{"IP"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := listUsedGrokPatterns(tt.in)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("want %v, got %v", tt.want, got)
			}
		})
	}
}

func TestGetAllUsedPatterns(t *testing.T) {
	patterns := map[string]string{
		"A": "%{B} %{C}",
		"B": "%{D}",
		"C": "literal",
		"D": "%{E}",
		"E": "",
	}

	got := getAllUsedPatterns(patterns, "%{A}")
	want := []string{"A", "B", "C", "D", "E"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("want %v, got %v", want, got)
	}

	// when patterns map is empty we still return top-level used names
	got2 := getAllUsedPatterns(map[string]string{}, "%{X} %{Y}")
	want2 := []string{"X", "Y"}
	if !reflect.DeepEqual(got2, want2) {
		t.Fatalf("want %v, got %v", want2, got2)
	}
}
