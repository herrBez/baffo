# Transpiler — Supported Components

This document lists the components the transpiler currently recognizes and the Go handler functions that implement them.

| Component | Plugin | Handler | Notes |
|---|---:|---|---|
| input | — | — | ❌ No input plugins registered (empty map) |
| filter | [aggregate](https://www.elastic.co/docs/reference/logstash/plugins/plugins-filters-aggregate) | `DealWithUnfeasiblePlugin` | ❌ Returns an error and return an empty processor list. There is no way to aggregate in Elasticsearch Ingest Pipelines |
| filter | [cidr](https://www.elastic.co/docs/reference/logstash/plugins/plugins-filters-cidr) | `DealWithCidr` | 1. Refresh Interval is not supported 2. Converted as script, CIDR netmasks are not computed once |
| filter | [csv](https://www.elastic.co/docs/reference/logstash/plugins/plugins-filters-csv) | `DealWithCSV` | ✅ (Notably `autodetect_column_names` and `autogenearte_column_names` not supported) |
| filter | [date](https://www.elastic.co/docs/reference/logstash/plugins/plugins-filters-date) | `DealWithDate` | ✅ |
| filter | [dissect](https://www.elastic.co/docs/reference/logstash/plugins/plugins-filters-dissect) | `DealWithDissect` | ✅ |
| filter | [drop](https://www.elastic.co/docs/reference/logstash/plugins/plugins-filters-drop) | `DealWithDrop` | ✅ |
| filter | [geoip](https://www.elastic.co/docs/reference/logstash/plugins/plugins-filters-geoip) | `DealWithGeoIP` | Limited configuration options available |
| filter | [grok](https://www.elastic.co/docs/reference/logstash/plugins/plugins-filters-grok) | `DealWithGrok` | Limited configuration options available |
| filter | [json](https://www.elastic.co/docs/reference/logstash/plugins/plugins-filters-json) | `DealWithJSON` | Limited configuration options available source and target. TODO: Add ecs_compatibility support|
| filter | [kv](https://www.elastic.co/docs/reference/logstash/plugins/plugins-filters-kv) | `DealWithKV` | Limited configuration options supported |
| filter | [mutate](https://www.elastic.co/docs/reference/logstash/plugins/plugins-filters-mutate) | `DealWithMutate` | ✅ (merge not supported yet) |
| filter | [prune](https://www.elastic.co/docs/reference/logstash/plugins/plugins-filters-prune) | `DealWithPrune` | Limited support |
| filter | [split](http://elastic.co/docs/reference/logstash/plugins/plugins-filters-split) | `DealWithUnfeasiblePlugin` | ❌ Returns an error and return an empty processor list. There is no way to replicate the split logic |
| filter | [syslog_pri](https://www.elastic.co/docs/reference/logstash/plugins/plugins-filters-syslog_pri) | `DealWithSyslogPri` | ✅ (Converted as script) |
| filter | [translate](https://www.elastic.co/docs/reference/logstash/plugins/plugins-filters-translate) | `DealWithTranslate` | ✅ Limited configuration options available/ |
| filter | [truncate](https://www.elastic.co/docs/reference/logstash/plugins/plugins-filters-truncate) | `DealWithTruncate` | ❌ Commented out in source (not active) |
| filter | [urldecode](https://www.elastic.co/docs/reference/logstash/plugins/plugins-filters-urldecode) | `DealWithURLDecode` | ✅ (Charset not supported) |
| filter | [useragent](https://www.elastic.co/docs/reference/logstash/plugins/plugins-filters-useragent) | `DealWithUserAgent` | ✅ (Caveats do apply with [ecs_compatibility: false](https://github.com/herrBez/baffo/issues/9)) |
| filter | [uuid](https://www.elastic.co/docs/reference/logstash/plugins/plugins-filters-uuid) | `DealWithUUID` | Supports `target` (including nested object fields) and `overwrite` through a script processor |
<!--- | output | [elasticsearch](https://www.elastic.co/docs/reference/logstash/plugins/plugins-outputs-elasticsearch) | `DealWithOutputElasticsearch` | Experimental: We simply invoke the ingest pipeline specified in the Elasticsearch output if any |
| output | [pipeline](https://www.elastic.co/docs/reference/logstash/plugins/plugins-outputs-pipeline) | `DealWithOutputPipeline` | Experimental: We add a pipeline processor to invoke the (converted) invoked pipeline |
--->
Notes
- The transpiler map shape is: map[string]map[string]TranspileProcessor — top-level keys are component types (`input`, `filter`, `output`).
- To add a plugin, register its handler in the appropriate sub-map with the plugin name as key.
- The `input` map is currently empty; inputs are not handled by this transpiler yet.

Example: adding a new filter handler (Go)
```go
transpiler["filter"]["myplugin"] = DealWithMyPlugin
```