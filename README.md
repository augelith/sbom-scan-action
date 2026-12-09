# Augelith SBOM scan

Check an SBOM for **known and actively exploited vulnerabilities**, in your GitHub workflow or on your own machine.

- **Your SBOM stays with you.** The scan runs in your runner. Only the package URL (name and version) of each component goes to [OSV.dev](https://osv.dev); the list of actively exploited vulnerabilities is downloaded from [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
- **CycloneDX and SPDX** (JSON), as made by Syft, cdxgen, Trivy, Yocto and others.
- **No account, no API key**, Python standard library only.
- **Fails the build on an actively exploited vulnerability** (configurable). Under the EU Cyber Resilience Act (CRA), manufacturers must report those within 24 hours.

## GitHub Action

```yaml
- uses: actions/checkout@v4
- uses: anchore/sbom-action@v0          # or any tool that writes an SBOM
  with:
    format: cyclonedx-json
    output-file: sbom.cdx.json
- uses: augelith/sbom-scan-action@v1
  with:
    sbom: sbom.cdx.json
    fail-on: exploited                    # exploited (default), any or none
```

The result appears as a job summary. Outputs: `vulnerable` and `exploited` (number of components).

## Command line

```bash
python3 augelith_sbom_scan.py sbom.cdx.json --markdown report.md
```

Exit code 1 when the `--fail-on` condition is met, 2 when the file can't be read.

## Limits

- Components without a purl are listed but not checked.
- OSV.dev coverage differs per ecosystem; for some Linux distributions a purl needs the distro qualifier to match.
- This is a snapshot. New vulnerabilities appear every day.

## Checked every night

Prefer not to set up anything? Use the [free SBOM scan](https://augelith.com/en/sbom-scan?utm_source=github&utm_medium=readme) on augelith.com (no account; the file is not stored). And [Augelith CRA monitoring](https://augelith.com/en/cra-monitoring?utm_source=github&utm_medium=readme) checks your products every night and emails you when a component gets actively exploited.

## License

MIT
