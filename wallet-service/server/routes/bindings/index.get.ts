/**
 * GET /bindings — implementation-plan.md §Step 4.1. Returns the full
 * routing table as a list of signed CardBindingAnnouncement envelopes, for
 * startup sync by a peer joining or recovering.
 */

import { getPool } from '../../db/client.js';
import { listRoutingTable } from '../../db/routing.js';
import { rowToEnvelope, type AnnouncementEnvelope } from '../../../src/federation/binding.js';

export default defineEventHandler(async () => {
  const pool = getPool();
  const rows = await listRoutingTable(pool);

  const envelopes: AnnouncementEnvelope[] = rows.map(rowToEnvelope);

  return { bindings: envelopes };
});
