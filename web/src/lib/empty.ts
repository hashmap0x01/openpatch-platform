import type { FleetSnapshot } from "@/lib/types";

/**
 * The honest starting point for the console: no endpoints, no findings and no
 * cached binaries. Real rows arrive from the server once an operator enrolls
 * an agent, imports a directory or adds a client by hand. The dashboard never
 * substitutes invented fleet rows for this state.
 */
export const EMPTY_SNAPSHOT: FleetSnapshot = {
  serverVersion: "",
  totals: {
    nodes: 0,
    online: 0,
    cache_bytes: 0,
    open_vulnerabilities: 0,
    kev_vulnerabilities: 0,
    enrolled_last_24h: 0,
  },
  nodes: [],
  vulnerabilities: [],
  cache: [],
  rings: [],
  tokens: [],
  audit: [],
  certificates: [],
  deployments: [],
  bundles: [],
  feeds: [],
  directory: null,
  proxmox: { integration: null, links: [] },
  pki: null,
  sessions: [],
  role: "",
  permissions: [],
};
