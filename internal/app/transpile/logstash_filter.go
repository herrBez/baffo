package transpile

import (
	"fmt"
	"strconv"

	ast "github.com/herrBez/baffo/ast"
	"github.com/rs/zerolog/log"
)

// Utility File that contains all utility functions to deal with Logstash Attributes

func validateFilterMatch(plugin ast.Plugin) error {
	var valid func(ast.Attribute) bool
	var expected string
	switch plugin.Name() {
	case "date":
		valid = validDateMatch
		expected = "an array containing a non-empty field and at least one non-empty date format"
	case "grok":
		valid = validGrokMatch
		expected = "a non-empty field mapped to non-empty patterns, or an array of non-empty field and pattern pairs"
	default:
		return nil
	}

	found := false
	for _, attr := range plugin.Attributes {
		if attr.Name() != "match" {
			continue
		}
		found = true
		if !valid(attr) {
			return fmt.Errorf("[Pos %s] %s filter match must be %s", attr.Pos(), plugin.Name(), expected)
		}
	}
	if !found {
		return fmt.Errorf("[Pos %s] %s filter requires a match attribute", plugin.Pos(), plugin.Name())
	}
	return nil
}

func validDateMatch(attr ast.Attribute) bool {
	array, ok := attr.(ast.ArrayAttribute)
	return ok && len(array.Attributes) >= 2 && nonEmptyMatchStrings(array.Attributes)
}

func validGrokMatch(attr ast.Attribute) bool {
	switch match := attr.(type) {
	case ast.ArrayAttribute:
		return len(match.Attributes) > 0 && len(match.Attributes)%2 == 0 && nonEmptyMatchStrings(match.Attributes)
	case ast.HashAttribute:
		for _, entry := range match.Entries {
			if field, ok := entry.Key.(ast.StringAttribute); !ok || field.Value() == "" {
				return false
			}
			switch patterns := entry.Value.(type) {
			case ast.StringAttribute:
				if patterns.Value() == "" {
					return false
				}
			case ast.ArrayAttribute:
				if len(patterns.Attributes) == 0 || !nonEmptyMatchStrings(patterns.Attributes) {
					return false
				}
			default:
				return false
			}
		}
		return len(match.Entries) > 0
	default:
		return false
	}
}

func nonEmptyMatchStrings(attributes []ast.Attribute) bool {
	for _, attr := range attributes {
		if element, ok := attr.(ast.StringAttribute); !ok || element.Value() == "" {
			return false
		}
	}
	return true
}

func hashAttributeToMapArray(attr ast.Attribute) map[string][]string {
	m := map[string][]string{}
	switch tattr := attr.(type) {
	case ast.HashAttribute:
		for _, entry := range tattr.Entries {
			var keyString string
			var values []string

			switch tKey := entry.Key.(type) {
			case ast.StringAttribute:
				keyString = tKey.Value()
			default:
				log.Panic().Msg("Expecting a string for the keys")
			}

			switch tValue := entry.Value.(type) {
			case ast.StringAttribute:
				values = []string{getStringAttributeString(tValue)}
			case ast.ArrayAttribute:
				values = getArrayStringAttributes(tValue)
			default:
				log.Panic().Msg("Expecting a string")
			}

			m[keyString] = values
		}
	default: // Unexpected Case --> PANIC
		log.Panic().Msgf("Unexpected Case %s", attr.String())
	}
	return m
}

func getBoolValue(attr ast.Attribute) bool {
	rawString := getStringAttributeString(attr)
	if rawString == "true" {
		return true
	} else if rawString == "false" {
		return false
	}
	log.Panic().Msg("Unexpected")
	return false
}

func getHashAttributeKeyValueUntyped(attr ast.Attribute) ([]string, []any) {
	keys := []string{}
	values := []any{}
	switch t := attr.(type) {
	case ast.HashAttribute:
		for _, entry := range t.Entries {
			switch tKey := entry.Key.(type) {
			case ast.StringAttribute:
				keys = append(keys, toElasticPipelineSelector(tKey.Value()))
			default:
				log.Panic().Msg("Unexpected key of type not string")
			}

			switch tValue := entry.Value.(type) {
			case ast.StringAttribute:

				if tValue.Value() == "true" || tValue.Value() == "false" {
					bv, _ := strconv.ParseBool(tValue.Value())

					values = append(values, bv)
				} else {
					values = append(values, toElasticPipelineSelector(tValue.Value()))
				}

			case ast.NumberAttribute:

				values = append(values, tValue.Value())

			default:
				log.Panic().Msg("Unexpected value type of type not string")
			}
		}
	// // For the Rename use-case
	// case ast.ArrayAttribute:
	// 	arrays := getArrayStringAttributes(attr)
	// 	if len(arrays)%2 != 0 {
	// 		log.Panic().Msg("Hash expected but an uneven list is provided")
	// 	}
	// 	for i := 0; i < len(arrays); i += 2 {
	// 		keys = append(keys, arrays[i])
	// 		values = append(values, arrays[i+1])
	// 	}

	default: // Unexpected Case --> PANIC
		log.Panic().Msgf("Unexpected Case %s", attr.String())
	}
	return keys, values
}

func getHashAttributeKeyValue(attr ast.Attribute) ([]string, []string) {
	keys := []string{}
	values := []string{}
	switch t := attr.(type) {
	case ast.HashAttribute:
		for _, entry := range t.Entries {
			switch tKey := entry.Key.(type) {
			case ast.StringAttribute:
				keys = append(keys, toElasticPipelineSelector(tKey.Value()))
			default:
				log.Panic().Msg("Unexpected key of type not string")
			}

			switch tValue := entry.Value.(type) {
			case ast.StringAttribute:
				values = append(values, toElasticPipelineSelector(tValue.Value()))
			case ast.NumberAttribute:
				// TODO: Fix the return value of the function or add a new function
				log.Warn().Msg("Converting a number to string")
				values = append(values, tValue.ValueString())

			default:
				log.Panic().Msg("Unexpected value type of type not string")
			}
		}
	// For the Rename use-case
	case ast.ArrayAttribute:
		arrays := getArrayStringAttributes(attr)
		if len(arrays)%2 != 0 {
			log.Panic().Msg("Hash expected but an uneven list is provided")
		}
		for i := 0; i < len(arrays); i += 2 {
			keys = append(keys, arrays[i])
			values = append(values, arrays[i+1])
		}

	default: // Unexpected Case --> PANIC
		log.Panic().Msgf("Unexpected Case %s", attr.String())
	}
	return keys, values
}

func getStringAttributeString(attr ast.Attribute) string {
	switch tattr := attr.(type) {
	case ast.StringAttribute:
		return tattr.Value()
	default:
		log.Panic().Msg("Not expected")
	}
	return ""
}

func getArrayStringAttributes(attr ast.Attribute) []string {
	values := []string{}
	switch tattr := attr.(type) {
	case ast.ArrayAttribute:
		for _, el := range tattr.Attributes {
			values = append(values, getStringAttributeString(el))
		}
	case ast.StringAttribute:
		values = append(values, getStringAttributeString(tattr))

	default:
		log.Panic().Msg("I will only an array of strings")
	}
	return values
}

func getArrayStringAttributeOrStringAttrubute(attr ast.Attribute) []string {
	values := []string{}
	switch tattr := attr.(type) {
	case ast.ArrayAttribute:
		for _, el := range tattr.Attributes {
			values = append(values, getStringAttributeString(el))
		}
	case ast.StringAttribute:
		values = append(values, getStringAttributeString(attr))
	default:
		log.Panic().Msg("I will only an array of strings")
	}
	return values
}

func hashAttributeToMap(attr ast.Attribute) map[string]string {
	m := map[string]string{}
	switch tattr := attr.(type) {
	case ast.HashAttribute:
		for _, entry := range tattr.Entries {
			var keyString string
			var valueString string

			switch tKey := entry.Key.(type) {
			case ast.StringAttribute:
				keyString = tKey.Value()
			default:
				log.Panic().Msg("Expecting a string for the keys")
			}

			switch tValue := entry.Value.(type) {
			case ast.StringAttribute:
				valueString = tValue.Value()
			default:
				log.Panic().Msg("Expecting a string")
			}

			m[keyString] = valueString
		}
	}
	return m
}

func isList(attr ast.Attribute) bool {
	switch attr.(type) {
	case ast.ArrayAttribute:
		return true
	default:
		return false
	}
}

func isHash(attr ast.Attribute) bool {
	switch attr.(type) {
	case ast.HashAttribute:
		return true
	default:
		return false
	}
}
