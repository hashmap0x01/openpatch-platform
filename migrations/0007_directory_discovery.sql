-- OpenPatch directory discovery alignment.
--
-- Active Directory's indexed objectCategory attribute is the correct filter
-- for computer objects; objectClass=computer is a compatibility spelling that
-- misses some objects and is slower on large domains. Existing integrations
-- that still carry the old default are upgraded in place.

ALTER TABLE directory_integrations
    ALTER COLUMN computer_filter SET DEFAULT '(objectCategory=computer)';

UPDATE directory_integrations
SET computer_filter = '(objectCategory=computer)'
WHERE btrim(computer_filter) = ''
   OR lower(btrim(computer_filter)) = '(objectclass=computer)';
