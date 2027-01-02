-- Allow operators to mark a failed patch as ignored (kept for audit/history,
-- excluded from active failed rollout counts). Existing rows unaffected.
ALTER TABLE available_patches DROP CONSTRAINT IF EXISTS available_patches_status_check;
ALTER TABLE available_patches ADD CONSTRAINT available_patches_status_check
  CHECK (status = ANY (ARRAY['pending','approved','caching','cached_ready','scheduled','installing','installed','failed','rolled_back','ignored']));
