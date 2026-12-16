# FUTURE.md - Priority Roadmap

Top priorities for the project, focused on the `transpile` subcommand. Grouped into
**Bugs** (wrong or surprising behaviour you can hit today), **Improvements** (missing
capabilities / ergonomics) and **Technical debt** (internal quality that slows us down).

Each item lists a stable ID, the current location, and a priority (P0 = do first).
File/line references were checked against `a5fb3a9` (merge of PR #27) and should be
re-checked before picking an item up. This extends the audit in [`analysis.md`](./analysis.md)
and the scratchpad in [`IDEA.md`](./IDEA.md); it is the curated "what to work on next" view.

> Already fixed in PR #27 (no longer listed below): `--translate_dir_path` bound to the
> wrong variable, `URLDecodeProcessor` serialising as `"user_agent"`, `csv convert`
> emitting every processor twice, the `os.Stat` nil-deref and `lint --auto-fix-id`.

---

## Bugs

The transpiler still has defects that produce **wrong pipelines** or **wrong exit codes**
without the user noticing. These are the highest value fixes because the whole point of
`transpile` is semantic fidelity.

| ID  | Priority | Location | Problem |
|-----|----------|----------|---------|
| B1  | P0 | `DealWithGeoIP:1011`, `DealWithKV:1697`, `DealWithJSON:1726`, `DealWithDissect:1783`, `DealWithURLDecode:1355` (all in `internal/app/transpile/transpile.go`) | Default `tag_on_failure` is guarded on `len(<processor>.OnFailure)` (a field never set on the freshly built processor) instead of the collected `onFailureProcessors`. An explicit `tag_on_failure` is **always** overwritten by the `_geoip_lookup_failure`/`_kv_filter_error`/... default. `Grok`/`Date`/`Mutate` correctly check `len(onFailureProcessors)`. |
| B2  | P1 | `transpile.go:114-117` | In file mode a parse error is logged and `continue`d **without** recording to `multierror` (the `Append` at line 116 is commented out). `Run` can return success even though a file failed to parse. Inline mode (line 93-95) already returns the error - make file mode consistent. |
| B3  | P1 | `transpile.go:294-308` + `:2102-2109` | Boolean-operator concatenation emits malformed Painless (`"!" + bOpComparator` -> `! && expr`) for `not in`/negations mixed with `and`/`or`. `transpileConstraint` joins conditions with `&&` without parenthesising operands, so operand-level `||` changes precedence. |
| B4  | P1 | `transpile.go:203-257`, `:749-772` | Special/nested selectors handled inconsistently. `getIfFieldIsDefinedAndEqualsValue` builds `ctx.%s` unbracketed (invalid Painless for `[@metadata][x]`, fields with `.`/`-`/`@`). Route all selectors through `toElasticPipelineSelector*`. |
| B5  | P2 | `transpile.go:1196-1213` + `:1293` | `DealWithGrok` keeps only the last `match` entry and pattern filtering only inspects `gp.Patterns[0]`. Multi-key `match` maps lose all but one entry. |
| B6  | P2 | `transpile.go:606-614` | `getAllUsedPatterns` has no cycle/dedup guard -> infinite recursion / stack overflow on self-referencing `pattern_definitions`. |
| B7  | P2 | `transpile.go:168-181` + `log.Panic()` sites | `transpileBoolExpression` calls `os.Exit(1)` (line 177) on `xor`/`nand`; `log.Panic()` turns bad user input into stack traces instead of a diagnostic. |
| B8  | P2 | `transpile.go:1989-2081` | `translate` ignores `override`/`target` and always writes into the source field, diverging from Logstash ECS semantics when `target` != `source`. |

### Quick wins (safe, small, high impact)

B1 is a handful of lines (mirror the `len(onFailureProcessors)` guard already used by
Grok/Date/Mutate) and fixes explicit `tag_on_failure` being silently ignored. B2 turns
silent failures into proper errors. Ship these first with golden-output regression tests

---

## Improvements

Missing capabilities and ergonomics. These are not wrong today, just incomplete.

| ID  | Priority | Area | Suggestion |
|-----|----------|------|------------|
| I1  | P1 | Output section | `transpiler["output"]` is populated (`elasticsearch`/`pipeline`, `transpile.go:161-162`) but the output loop is commented out (`:2175-2177`). Either finish output handling or remove the dead map entries so users are not misled. |
| I2  | P1 | Grok | Support multi-key `match` and `break_on_match=false` (emit one grok processor per pattern). Today `break_on_match=false` only logs a warning (`:1320-1323`). |
| I3  | P1 | Grok | Respect `patterns_dir` ordering/multiple dirs and let the CLI override apply without clobbering the translate path. |
| I4  | P2 | `@metadata` / cleanup | The cleanup processor removes `@metadata` (`:2181-2186`), a legitimate Logstash field. Gate it behind an explicit flag and warn, so the "keep semantics close" default is not violated. |
| I5  | P2 | Grok / CIDR | Patterns and CIDR are recompiled per document (`new CIDR(n)` per event). Document the cost and steer users to a single-pass grok where possible. |
| I6  | P2 | Diagnostics | Structured (JSON) warnings on stderr plus a `--strict` flag that turns any "not supported" warning into an error for CI/wrappers. |
| I7  | P2 | `@metadata` handling | Make `{{ @metadata.x }}` resolve to the correct Painless accessor consistently across all selector contexts (`ProcessorContext`, `ScriptContext`, `CidrContext`, ...). |
| I8  | P3 | Plugin coverage | `truncate` is commented out (`:1444`), `csv` lacks `autodetect_column_names`/`autogenerate_column_names`, `mutate merge` is unsupported, `prune`/`translate` are minimal. Keep `internal/app/transpile/README.md` in sync and prioritise by real-world usage. |
| I9  | P3 | CLI | The `--idiomatic` preset overlaps awkwardly with the individual flags. Expose a single documented preset and validate incompatible combinations (some checks already exist in `PreRunE`). |
| I10 | P3 | Output format | Add `--output json|yaml` and `--pretty` for the generated pipelines instead of always emitting a single compact JSON line (`printPipeline`, `:2194-2226`). |

---

## Technical debt

Internal quality issues that make the above risky and slow to change.

| ID  | Priority | Location | Debt |
|-----|----------|----------|------|
| TL1 | P0 | `internal/app/transpile/transpile_test.go` | **No golden-output tests.** The suite only exercises condition/selector helpers; nothing runs a full config and asserts the whole generated pipeline JSON, so bugs like the (now fixed) CSV duplicate and URLDecode key went unnoticed. Add table-driven golden tests before tackling the remaining bugs. |
| TL2 | P1 | `transpile.go`, `transpile_apply.go`, `transpile_helper.go` | Copy-pasted boilerplate: every processor repeats `WithIf`/`WithTag`/`WithOnFailure`/`WithDescription`/`MarshalJSON`. Extract a shared embeddable `CommonFields` mixin to shrink ~1000 lines and remove per-type drift (e.g. unused `TargetField` on Join/Gsub). |
| TL3 | P1 | `transpile_apply.go:174`, `transpile_helper.go:17`, `transpile.go:2081` | Dead code: `MyIteration` returns a discarded `NewIngestPipeline("placeholder")`; `Constraints.String()` ignores the result of `transpileConstraint`; `DealWithMissingTranspiler` is never referenced. Remove or wire up. |
| TL4 | P1 | `transpile.go:369-374` | `randomString` calls deprecated `rand.Seed(time.Now().UnixNano())` per call and uses global state. Autogenerated plugin IDs are non-reproducible, making golden tests flaky. Use `math/rand/v2` or a seeded package-level `*rand.Rand`, and make IDs deterministic (position-based). |
| TL5 | P2 | `DealWithPlugin` (`transpile.go:1575-1642`) | On-failure/on-success flow is hard to follow and inconsistent across plugins: some set `onFailureProcessors`, others check `len(<proc>.OnFailure)` (source of B1). Centralise default-tag handling so it cannot drift again. |
| TL6 | P2 | `TRANSPILER_PREFIX` (`transpile.go:36`) + field naming | Temporary fields are keyed by plugin id + length, which can collide on repeated ids; `@metadata` removal hides the protocol from users. Document the temporary-field contract and make names position-based and collision-free. |
| TL7 | P2 | Whole package | Several functions mutate and return slices in place (`DealWithMutateAttributes`), making ordering fragile. Prefer returning new slices / small builder helpers. |
| TL8 | P2 | `transpile.go` imports / `gofmt` | The import block is disorganised (`bytes`, `fmt`, `reflect`, `math/rand` at line 33 split by blank lines); `gofmt -l` also flags `ast/ast.go`, `ast/astutil/escape.go`. Run `gofmt`/`goimports` and add a CI lint gate. |
| TL9 | P3 | Dependencies (`IDEA.md` §3, PR #24) | Drop `hashicorp/go-multierror` for `errors.Join` and `pkg/errors` for `fmt.Errorf("%w")`. Behaviour-changing (lint does string matching on error text) so it needs its own PR plus golden-output tests first. |
| TL10| P3 | `transpile.go:1273` | `patterns_dir` parsing rebuilds a regexp per line (`regexp.MustCompile` inside the file loop) and re-reads the filesystem per grok plugin. Hoist the regexp and cache loaded pattern dirs. |
| TL11| P3 | `painless.go` | A `PNode` Painless-AST builder exists but is barely used; most Painless is emitted via `fmt.Sprintf` string concatenation across many functions, which is error-prone (see B3). Consider consolidating expression generation through `painless.go`. |

---

## Suggested sequencing

1. **TL1 + TL4 first** - add golden-output tests and deterministic IDs. Everything else
   becomes verifiable and reproducible.
2. **B1** - fix the on-failure default-tag guards (one pattern, several call sites) with a
   golden test per plugin.
3. **B2** - surface parse errors so CI/scripts behave correctly.
4. **B3, B4, B5, B6** - semantic correctness of conditions, selectors and grok, now backed
   by tests.
5. **B7, B8** - stop killing the process on user input; fix `translate` targeting.
6. **I1-I3** - finish/clean the output section and grok feature-completeness.
7. **TL2, TL3, TL5** - reduce boilerplate and centralise the on-failure flow to prevent
   regressions.
8. Remaining Improvements and debt as capacity allows.

> Re-run `go build ./...`, `go vet ./...` and `go test -race ./...` before and after each
> item; validate against the [Baffo Testsuite](https://github.com/herrBez/baffo-testsuite)
> for semantic equivalence where behaviour changes.

(see TL1).
