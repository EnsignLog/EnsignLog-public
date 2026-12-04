# EnsignLog — public seals

EnsignLog keeps a time-stamped archive of the public MiCA registers of the European Union: the ESMA interim MiCA register and the public lists of national competent authorities.

Four times a day the registers are downloaded exactly as published and stored unmodified. Each capture is then sealed: a SHA-256 hash of its manifest (the list of every file captured, with its own SHA-256 hash, size and download time) is chained to the previous capture.

This repository publishes those seals, so that anyone can check that the archive has not been altered after the fact.

## What is published here

| Path | Content |
|---|---|
| `seals/YYYY/MM/<run_id>.txt` | One line per capture: run identifier (UTC), manifest SHA-256 and chain hash |
| `seals/chain.jsonl` | The full seal chain, one JSON object per capture |
| `annotations/chain.jsonl` | Hashes of the separate, append-only annotation log (explanations added after a change is observed) |

The captured files themselves, and any analysis derived from them, are not published here.

## Capture schedule

Every day at 01:41, 07:41, 13:41 and 19:41 UTC. Times recorded by EnsignLog are the times of observation; official registers publish dates, not times.

## How to verify

Each line of `seals/chain.jsonl` contains `manifest_sha256`, `prev_chain_hash` and `chain_hash`, where

```
chain_hash = SHA-256( prev_chain_hash + manifest_sha256 )
```

with both values as lowercase hexadecimal text and `prev_chain_hash` of the first capture equal to 64 zeros.

1. Recompute every `chain_hash` in order: each must match, and each `prev_chain_hash` must equal the previous line's `chain_hash`.
2. Given a capture manifest supplied by EnsignLog, its SHA-256 must equal the `manifest_sha256` published for that `run_id`.
3. Every file listed in that manifest must match the SHA-256 recorded for it.
4. The Git history of this repository gives an independent record of when each seal was published.

The annotation chain follows the same rule, with `record_sha256` in place of `manifest_sha256`.

## Sources

Public registers are captured from the publishing authorities and remain their work:

- **ESMA** — Interim MiCA register. © European Securities and Markets Authority. ESMA does not endorse EnsignLog or any analysis derived from its data. The register is available free of charge at esma.europa.eu.
- **AMF (France)** — List of crypto-asset service providers, published on data.gouv.fr under the Licence Ouverte / Open Licence 2.0.
- **AFM (Netherlands)** — Crypto-asset service provider register. Source: Autoriteit Financiële Markten (AFM).
- **BaFin (Germany)** — Company database. © Bundesanstalt für Finanzdienstleistungsaufsicht.
- **CNMV (Spain)** — List of crypto-asset service providers. Source: Comisión Nacional del Mercado de Valores.
- **CySEC (Cyprus)** — MiCAR crypto-asset entities. Source: Cyprus Securities and Exchange Commission. Available free of charge at cysec.gov.cy.

## License

The seal files and documentation in this repository are dedicated to the public domain under CC0 1.0 Universal (see `LICENSE`). The source registers are not published here and remain subject to the terms of the authorities that publish them.

## About

EnsignLog is a product of EMERGE.

## Contact

- Website: https://ensignlog.com
- Email: info@ensignlog.com
