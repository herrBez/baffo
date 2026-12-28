package transpile

import (
	"reflect"
	"testing"

	ast "github.com/herrBez/baffo/ast"
)

func TestGetHashAttributeKeyValueUntyped(t *testing.T) {
	tests := []struct {
		name       string
		input      ast.Attribute
		wantKeys   []string
		wantValues []any
	}{
		{
			name:       "empty hash",
			input:      ast.NewHashAttribute("test"),
			wantKeys:   []string{},
			wantValues: []any{},
		},
		{
			name: "populated hash",
			input: ast.NewHashAttribute("test",
				ast.NewHashEntry(
					ast.NewStringAttribute("test", "enabled", ast.DoubleQuoted),
					ast.NewStringAttribute("test", "true", ast.DoubleQuoted),
				),
				ast.NewHashEntry(
					ast.NewStringAttribute("test", "count", ast.DoubleQuoted),
					ast.NewNumberAttribute("test", 42),
				),
			),
			wantKeys:   []string{"enabled", "count"},
			wantValues: []any{true, float64(42)},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keys, values := getHashAttributeKeyValueUntyped(tt.input)

			if keys == nil {
				t.Fatal("expected keys to be initialized, got nil")
			}
			if values == nil {
				t.Fatal("expected values to be initialized, got nil")
			}
			if !reflect.DeepEqual(keys, tt.wantKeys) {
				t.Errorf("expected keys %v, got %v", tt.wantKeys, keys)
			}
			if !reflect.DeepEqual(values, tt.wantValues) {
				t.Errorf("expected values %v, got %v", tt.wantValues, values)
			}
		})
	}
}

func TestGetHashAttributeKeyValue(t *testing.T) {
	tests := []struct {
		name       string
		input      ast.Attribute
		wantKeys   []string
		wantValues []string
	}{
		{
			name:       "empty hash",
			input:      ast.NewHashAttribute("test"),
			wantKeys:   []string{},
			wantValues: []string{},
		},
		{
			name:       "empty array",
			input:      ast.NewArrayAttribute("test"),
			wantKeys:   []string{},
			wantValues: []string{},
		},
		{
			name: "populated hash",
			input: ast.NewHashAttribute("test",
				ast.NewHashEntry(
					ast.NewStringAttribute("test", "old", ast.DoubleQuoted),
					ast.NewStringAttribute("test", "new", ast.DoubleQuoted),
				),
			),
			wantKeys:   []string{"old"},
			wantValues: []string{"new"},
		},
		{
			name: "rename array",
			input: ast.NewArrayAttribute("test",
				ast.NewStringAttribute("test", "old", ast.DoubleQuoted),
				ast.NewStringAttribute("test", "new", ast.DoubleQuoted),
			),
			wantKeys:   []string{"old"},
			wantValues: []string{"new"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keys, values := getHashAttributeKeyValue(tt.input)

			if keys == nil {
				t.Fatal("expected keys to be initialized, got nil")
			}
			if values == nil {
				t.Fatal("expected values to be initialized, got nil")
			}
			if !reflect.DeepEqual(keys, tt.wantKeys) {
				t.Errorf("expected keys %v, got %v", tt.wantKeys, keys)
			}
			if !reflect.DeepEqual(values, tt.wantValues) {
				t.Errorf("expected values %v, got %v", tt.wantValues, values)
			}
		})
	}
}

func TestGetArrayStringAttributes(t *testing.T) {
	functions := []struct {
		name string
		fn   func(ast.Attribute) []string
	}{
		{name: "getArrayStringAttributes", fn: getArrayStringAttributes},
		{name: "getArrayStringAttributeOrStringAttrubute", fn: getArrayStringAttributeOrStringAttrubute},
	}

	tests := []struct {
		name  string
		input ast.Attribute
		want  []string
	}{
		{
			name:  "empty array",
			input: ast.NewArrayAttribute("test"),
			want:  []string{},
		},
		{
			name:  "single string",
			input: ast.NewStringAttribute("test", "value", ast.DoubleQuoted),
			want:  []string{"value"},
		},
		{
			name: "populated array",
			input: ast.NewArrayAttribute("test",
				ast.NewStringAttribute("test", "first", ast.DoubleQuoted),
				ast.NewStringAttribute("test", "second", ast.DoubleQuoted),
			),
			want: []string{"first", "second"},
		},
	}

	for _, function := range functions {
		t.Run(function.name, func(t *testing.T) {
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					got := function.fn(tt.input)

					if got == nil {
						t.Fatal("expected values to be initialized, got nil")
					}
					if !reflect.DeepEqual(got, tt.want) {
						t.Errorf("expected values %v, got %v", tt.want, got)
					}
				})
			}
		})
	}
}
