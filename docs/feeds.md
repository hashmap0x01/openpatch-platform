# Data feeds and licenses

OpenPatch code is MIT licensed. The vulnerability and exploit-data feeds it
reads at runtime are separate works with their own terms. This page records
what the server fetches, how each feed is used, and what attribution or
redistribution limits apply. Check the upstream links before mirroring feeds or
sharing exported findings outside your organisation.

All feed endpoints can be overridden with environment variables (see
`server/internal/config/config.go`), which is how an air-gapped site points at
an internal mirror or imports data through a signed air-gap bundle.

| Feed | Endpoint / variable | Used for | License / terms |
| --- | --- | --- | --- |
| OSV | `https://api.osv.dev` · `OPENPATCH_OSV_URL` | Package-level advisories queried per exact `package@version` (Debian, Ubuntu, Alpine, RHEL-family, Homebrew, and others OSV supports); CVE ids, severity vectors, fixed versions, descriptions | OSV data is published under CC-BY 4.0. OSV aggregates upstream databases, and each advisory keeps its source's license (for example the Go vulnerability database is CC-BY 4.0, the Rust advisory database CC0 1.0, the GitHub Advisory Database CC-BY 4.0). Attribution: "OSV (osv.dev)". |
| CISA KEV | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` · `OPENPATCH_KEV_URL` | "Known exploited" context joined to findings by CVE id; context only, never a finding on its own | CISA publishes the KEV catalog under CC0 1.0 (public domain dedication) per CISA's catalog license; attribution to CISA is good practice. |
| EPSS | `https://epss.cyentia.com/epss_scores-current.csv.gz` · `OPENPATCH_EPSS_URL` | Exploit-probability score joined to catalog CVEs by CVE id | FIRST/EPSS publishes scores for free public use and requests attribution when used in products; redistribution and republishing are governed by FIRST's current EPSS terms (https://www.first.org/epss/). The EPSS tooling repository's code is MIT, which is not the data license. Do not modify the data and republish it as your own. |
| Arch Linux Security Advisories | `https://security.archlinux.org/issues/all.json` · `OPENPATCH_ARCH_ASA_URL` | Version-gated advisories for pacman packages (OSV has no Arch ecosystem) | Published by the Arch Linux security tracker; no explicit open-data license is stated on the tracker. Use it under the tracker's terms and verify before redistributing the data itself. |

Notes:

- NVD/CVE JSON is **not** fetched by this code today. Findings created from
  `imported` vulnerabilities use whatever source the operator imported; keep
  that source's license and attribution in the import metadata.
- OpenPatch stores derived feed data in PostgreSQL and exports it in reports,
  CSV/JSON exports, and signed air-gap bundles. That data remains subject to the
  feed terms above; the MIT license of this repository does not relicense it.
- Reports and exported bundles should keep feed attribution (OSV, CISA KEV,
  FIRST EPSS, Arch Linux) when they contain rows derived from those feeds.
- An air-gapped deployment has no live feed refresh. It uses the last synced
  database state or data imported from a signed air-gap bundle; record the
  export date alongside shared bundles so recipients know the data age.
