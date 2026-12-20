# Baffo

Baffo is a **fork of [logstash-config](https://github.com/breml/logstash-config)** with an added `transpile` command that converts **Logstash Pipelines** into **Elasticsearch Ingest Pipelines**.

[![Test Status](https://github.com/herrBez/baffo/workflows/Test/badge.svg)](https://github.com/herrBez/baffo/actions?query=workflow%3ATest)
[![Go Report Card](https://goreportcard.com/badge/github.com/herrBez/baffo)](https://goreportcard.com/report/github.com/herrBez/baffo)
[![GoDoc](https://pkg.go.dev/badge/github.com/herrBez/baffo)](https://pkg.go.dev/github.com/herrBez/baffo)
[![License](https://img.shields.io/badge/license-Apache_2.0-blue.svg)](LICENSE)

---

## Overview

`baffo` is a CLI tool to check, lint, format, and transpile Logstash configuration files.
The main highlight is the transpile command, which converts Logstash pipelines into Elasticsearch ingest pipelines while preserving as much semantic equivalence as possible.

## Getting Started

You can try out the tool online at https://herrbez.github.io/baffo/. Simply paste your Logstash pipeline and
see the conversion in action.

The browser demo is deployed by **Deploy Pages** using GitHub Actions Pages artifacts.
`/` serves the selected release tag, and `/master/` serves the `master` preview. Every
publish builds both channels into one artifact. Tag selection requires the site tooling,
`--inline` support, and the WASM input adapter; incompatible historical tags are never
built. If no compatible tag exists, `/` uses a clearly labelled master bootstrap until
the first compatible release is tagged. Pull requests validate without deploying.
Manual dispatches can select a channel, using a tag ref for release or `master` for the
master channel. GitHub Pages must use **GitHub Actions** as its publishing source; the
`gh-pages` branch is not used for deployment.

For more advanced usage—such as converting multiple pipelines or integrating into your workflow—install baffo locally.


## Installation

```bash
go install github.com/herrBez/baffo/cmd/baffo@latest
```


## Name

The word `baffo` means `mustache` in Italian, chosen to clearly indicate that this project is a fork of the original Mustache. The original name is inspired by the original Logstash Logo ([wooden character with an eye-catching mustache](https://www.elastic.co/de/blog/high-level-logstash-roadmap-is-published)).

## Commands

### Transpile

The `transpile` command transpiles a Logstash Pipelines to one or more Elasticsearch Ingest Pipelines:

```shell
baffo transpile file.conf
```


For the transpilation we have different flags at disposal:

- `add_default_global_on_failure`: whether to add a default global on failure processor
- `deal_with_error_locally`: whether to deal with the errors locally à là Logstash (e.g., by adding the tag on error by default)
- `fidelity`: whether we want to keep the correct the if-else semantic, i.e., calculating the condition only once
- `pipeline_threshold`: determine how many processors will cause the creation of a new pipeline when converting if-else statements
- `add_cleanup_processor`: whether we add a final remove processor to remove temporary fields created by the transpiler (and the `@metadata` field)
- `inline`: whether the positional arguments are the script or a path to the script (default)
- `patterns_dir_path`: override the grok patterns_dir by default is empty

By default, we try to keep the semantics as close as possible with the original Logstash Pipeline. To obtain idiomatic pipelines, consider using the following settings:

```
baffo transpile file.conf \
  --deal_with_error_locally=false \
  --pipeline_threshold=10 \
  --add_default_global_on_failure=true \
  --fidelity=false
```

> ⚠️ Disclaimer: Semantic equivalence between the input Logstash pipelines and the generated Elasticsearch ingest pipelines is not formally guaranteed. The output should not be used in production without careful review and testing.


If you need a quick conversion without bothering creating a file you can:

```
baffo transpile /dev/stdin --deal_with_error_locally=false \
  --pipeline_threshold 10 \
  --add_default_global_on_failure=true \
  --fidelity=false \
  --inline=true \
  'filter{ mutate { add_field => {"[test]" => "foo"}}}'
```

The program outputs a JSON Dictionary with one entry per generated pipeline.
The main-pipeline is called `main-pipeline-<filename>`.

You can use tools like `yq` and `jq` to manipulate them.

**More Details** To get more details about the plugins that are currently supported
for conversions we refer to the [dedicated documentation](./internal/app/transpile/README.md).

**Testsuite**
To verify that the Elasticsearch ingest pipelines generated from Logstash pipelines behave as expected, we use the [Baffo Testsuite](https://github.com/herrBez/baffo-testsuite). This testsuite provides a collection of sample (Logstash) pipelines and automated checks to assess semantic equivalence between the original Logstash configuration and the transpiled Elasticsearch pipelines.

#### Check 

The `check` command verifies the syntax of Logstash configuration files:

```shell
baffo check file.conf
```

#### Lint

The `lint` command checks for problems in Logstash configuration files.

The following checks are performed:

* Valid Logstash configuration file syntax
* No comments in exceptional places (these are comments, that are valid by the Logstash configuration file syntax, but
  but are located in exceptional or uncommon locations)
* Precence of an `id` attribute for each plugin in the Logstash configuration

If the `--auto-fix-id` flag is passed, each plugin gets automatically an ID. Be aware, that this potentially reformats
the Logstash configuration files.

```shell
baffo lint --auto-fix-id file.conf
```

#### format

With the `format` command, baffo returns the provided configuration files in a standardized format (indentation,
location of comments). By default, the reformatted file is print to standard out. If the flag `--write-to-source`
is provided, the Logstash config files are reformatted in place.

```shell
baffo format --write-to-source file.conf
```

Use the `--help` flag to get more information about the usage of the tool.

## Rebuild parser

1. Get and install [pigeon](https://github.com/mna/pigeon).
2. Run `go generate` in the root directory of this repository.

## Author/Attribution

The project is a fork of [Logstash Config](https://github.com/breml/logstash-config) by Lucas Bremgartner ([breml](https://github.com/breml))

This fork adds transpile support for Elasticsearch ingest pipelines.

## Contributing

We welcome contributions of all kinds—bug reports, feature requests, documentation improvements, and code contributions! Read more in the [CONTRIBUTING.md](./CONTRIBUTING.md) file.

## License

[Apache 2.0](LICENSE)
