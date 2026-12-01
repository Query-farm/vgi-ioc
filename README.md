<p align="center">
  <a href="https://query.farm">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/logo/wordmark-dark.svg">
      <img src="https://query.farm/media-kit/logo/wordmark-light.svg" alt="Query.Farm" width="300">
    </picture>
  </a>
</p>

<h1 align="center">Extract & Defang/Refang Threat Indicators (IOCs) in DuckDB</h1>

<p align="center">
  <a href="https://github.com/Query-farm/vgi-ioc/actions/workflows/ci.yml"><img src="https://github.com/Query-farm/vgi-ioc/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/Query-farm/vgi-ioc/releases/latest"><img src="https://img.shields.io/github/v/release/Query-farm/vgi-ioc?sort=semver&color=45632F" alt="Latest release"></a>
  <a href="https://query.farm/products/orchard/connectors/ioc/"><img src="https://img.shields.io/badge/docs-Orchard-D9A441" alt="Documentation on Orchard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/shields/vgi-worker.svg" alt="vgi worker: query.farm" height="20"></a>
</p>

<p align="center"><b>vgi-ioc</b> · a <a href="https://query.farm/vgi/">VGI</a> worker by <a href="https://query.farm">Query.Farm</a></p>

A [VGI](https://query.farm) worker (Rust, a compiled binary) that brings
**cyber-threat indicator (IOC) extraction and defanging/refanging** to DuckDB /
SQL over Apache Arrow. DuckDB launches the worker and talks to it over Arrow
IPC; the functions appear under the catalog `ioc`, schema `main`.

<p align="center">
  <a href="https://query.farm/products/orchard/connectors/ioc/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/products/orchard/orchard-banner-dark.png">
      <img src="https://query.farm/media-kit/products/orchard/orchard-banner-light.png" alt="Documentation and hosting on Orchard: every function and table with runnable examples; run it yourself or let Query.Farm host it" width="640">
    </picture>
  </a>
</p>

## Quick start

```sql
SET allow_extension_repositories = 'allowed';

CREATE EXTENSION REPOSITORY IF NOT EXISTS query_farm
    WITH PREFIX 'https://duckdb-extensions.query.farm';

INSTALL vgi FROM query_farm;
LOAD vgi FROM query_farm;

ATTACH 'ioc' AS ioc (
  TYPE vgi,
  LOCATION 'github-auto://Query-farm/vgi-ioc'
);

-- Extract every distinct indicator from a defanged report as (type, value)
-- rows.
SELECT type, value
FROM ioc.main.extract_iocs(
  'beacon to hxxp://evil[.]com from 10[.]0[.]0[.]5'
)
ORDER BY type, value;

-- Count the indicators in a report, grouped by type.
SELECT type, count(*) AS n
FROM ioc.main.extract_iocs(
  'c2 hxxp://evil[.]com from 10[.]0[.]0[.]5 and bad[at]evil[.]com'
)
GROUP BY type
ORDER BY type;

-- Defang a live URL so it is safe to paste into a report.
SELECT ioc.main.defang('http://evil.com/x') AS safe;
```

## Documentation

- **[Orchard: Extract & Defang/Refang Threat Indicators (IOCs)](https://query.farm/products/orchard/connectors/ioc/)**: every function and table, with examples you can run, and setup for each way to run the worker (release binary, signed Docker image, or your own server).
- [Catalog reference](https://query.farm/products/orchard/connectors/ioc/#catalog): the full list of functions and tables with their arguments and columns.
- [Executed notebooks](notebooks/README.md): worked analyses using the published worker.
- [What is VGI?](https://query.farm/vgi/): the protocol that connects workers like this one to DuckDB.

<p align="center">
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/products/vgi/vgi-logo.png" alt="VGI: Vector Gateway Interface" width="160"></a>
</p>

## License

MIT, see [LICENSE](LICENSE). Written by [Query.Farm](https://query.farm).

Copyright 2026 Query Farm LLC - https://query.farm
