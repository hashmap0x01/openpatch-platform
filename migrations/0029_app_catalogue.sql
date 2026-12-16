-- P2.6: third-party application patching catalogue v1.
-- Signed manifest + operator-published release artifacts (from patch_cache),
-- silent install/rollback recipes, starter catalogue of high-value apps.
CREATE TABLE IF NOT EXISTS app_catalogue (
    app_key       TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    vendor        TEXT NOT NULL DEFAULT '',
    category      TEXT NOT NULL DEFAULT 'utility',
    description   TEXT NOT NULL DEFAULT '',
    homepage      TEXT NOT NULL DEFAULT '',
    platforms     JSONB NOT NULL DEFAULT '["windows","linux","macos"]'::jsonb,
    detect_names  JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS app_releases (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    app_key        TEXT NOT NULL REFERENCES app_catalogue (app_key) ON DELETE CASCADE,
    platform       TEXT NOT NULL CHECK (platform IN ('windows', 'linux', 'macos')),
    version        TEXT NOT NULL,
    cache_id       UUID NOT NULL REFERENCES patch_cache (id) ON DELETE RESTRICT,
    sha256         TEXT NOT NULL DEFAULT '',
    file_name      TEXT NOT NULL DEFAULT '',
    silent_args    JSONB NOT NULL DEFAULT '[]'::jsonb,
    uninstall_args JSONB NOT NULL DEFAULT '[]'::jsonb,
    rollback_mode  TEXT NOT NULL DEFAULT 'none'
                   CHECK (rollback_mode IN ('script', 'msi', 'none')),
    published      BOOLEAN NOT NULL DEFAULT TRUE,
    published_by   TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (app_key, platform, version)
);

ALTER TABLE available_patches
    ADD COLUMN IF NOT EXISTS app_key TEXT NOT NULL DEFAULT '';
ALTER TABLE available_patches
    ADD COLUMN IF NOT EXISTS recipe JSONB NOT NULL DEFAULT '{}'::jsonb;
CREATE INDEX IF NOT EXISTS available_patches_app_idx
    ON available_patches (node_id, app_key, status);

-- Starter definitions only: no versions, URLs or checksums are invented here.
-- Operators upload vendor installers to the local patch cache (checksum is
-- computed on upload) and publish a release by API or console.
INSERT INTO app_catalogue (app_key, name, vendor, category, description, homepage, platforms, detect_names) VALUES
('google-chrome', 'Google Chrome', 'Google', 'browser', 'Chromium-based web browser', 'https://www.google.com/chrome/', '["windows","linux","macos"]', '["Google Chrome","chrome","google-chrome-stable"]'),
('mozilla-firefox', 'Mozilla Firefox', 'Mozilla', 'browser', 'Open-source web browser', 'https://www.mozilla.org/firefox/', '["windows","linux","macos"]', '["Mozilla Firefox","firefox","Firefox"]'),
('microsoft-edge', 'Microsoft Edge', 'Microsoft', 'browser', 'Chromium-based enterprise browser', 'https://www.microsoft.com/edge', '["windows","linux","macos"]', '["Microsoft Edge","msedge","Microsoft Edge Update"]'),
('brave-browser', 'Brave', 'Brave Software', 'browser', 'Privacy-focused Chromium browser', 'https://brave.com/', '["windows","linux","macos"]', '["Brave","brave-browser","Brave Browser"]'),
('temurin-jre', 'Eclipse Temurin JRE', 'Eclipse Adoptium', 'runtime', 'OpenJDK Java runtime (JRE)', 'https://adoptium.net/', '["windows","linux","macos"]', '["Eclipse Temurin JRE","Temurin JRE","java"]'),
('temurin-jdk', 'Eclipse Temurin JDK', 'Eclipse Adoptium', 'runtime', 'OpenJDK Java development kit', 'https://adoptium.net/', '["windows","linux","macos"]', '["Eclipse Temurin JDK","Temurin JDK","jdk"]'),
('openjdk', 'OpenJDK', 'OpenJDK', 'runtime', 'OpenJDK distribution', 'https://openjdk.org/', '["windows","linux","macos"]', '["OpenJDK","java-17-openjdk","java-21-openjdk"]'),
('nodejs', 'Node.js', 'OpenJS Foundation', 'runtime', 'JavaScript runtime', 'https://nodejs.org/', '["windows","linux","macos"]', '["Node.js","nodejs","node"]'),
('python', 'Python', 'Python Software Foundation', 'runtime', 'Python interpreter', 'https://www.python.org/', '["windows","linux","macos"]', '["Python","python3"]'),
('7zip', '7-Zip', 'Igor Pavlov', 'archive', 'File archiver', 'https://www.7-zip.org/', '["windows","linux"]', '["7-Zip","7zip","p7zip-full"]'),
('winrar', 'WinRAR', 'RARLAB', 'archive', 'RAR/ZIP archive utility', 'https://www.win-rar.com/', '["windows"]', '["WinRAR"]'),
('notepadpp', 'Notepad++', 'Don Ho', 'utility', 'Text and source editor', 'https://notepad-plus-plus.org/', '["windows"]', '["Notepad++"]'),
('adobe-acrobat-reader', 'Adobe Acrobat Reader', 'Adobe', 'pdf', 'PDF reader', 'https://get.adobe.com/reader/', '["windows","macos"]', '["Adobe Acrobat Reader","Adobe Acrobat Reader DC","Acrobat Reader"]'),
('foxit-reader', 'Foxit PDF Reader', 'Foxit', 'pdf', 'PDF reader and editor', 'https://www.foxit.com/pdf-reader/', '["windows","macos"]', '["Foxit PDF Reader","Foxit Reader"]'),
('libreoffice', 'LibreOffice', 'The Document Foundation', 'office', 'Open-source office suite', 'https://www.libreoffice.org/', '["windows","linux","macos"]', '["LibreOffice","libreoffice"]'),
('gimp', 'GIMP', 'GIMP Team', 'media', 'Image editor', 'https://www.gimp.org/', '["windows","linux","macos"]', '["GIMP","gimp"]'),
('vlc', 'VLC media player', 'VideoLAN', 'media', 'Media player', 'https://www.videolan.org/vlc/', '["windows","linux","macos"]', '["VLC media player","vlc"]'),
('blender', 'Blender', 'Blender Foundation', 'media', '3D creation suite', 'https://www.blender.org/', '["windows","linux","macos"]', '["Blender"]'),
('audacity', 'Audacity', 'Muse Group', 'media', 'Audio editor', 'https://www.audacityteam.org/', '["windows","linux","macos"]', '["Audacity"]'),
('git', 'Git for Windows', 'Git', 'developer', 'Distributed version control', 'https://git-scm.com/', '["windows","linux","macos"]', '["Git","git"]'),
('putty', 'PuTTY', 'Simon Tatham', 'remote', 'SSH and telnet client', 'https://www.putty.org/', '["windows","linux"]', '["PuTTY","putty"]'),
('filezilla', 'FileZilla', 'FileZilla Project', 'remote', 'FTP/SFTP client', 'https://filezilla-project.org/', '["windows","linux","macos"]', '["FileZilla","filezilla"]'),
('keepassxc', 'KeePassXC', 'KeePassXC Team', 'security', 'Password manager', 'https://keepassxc.org/', '["windows","linux","macos"]', '["KeePassXC","keepassxc"]'),
('wireshark', 'Wireshark', 'Wireshark Foundation', 'network', 'Network protocol analyzer', 'https://www.wireshark.org/', '["windows","linux","macos"]', '["Wireshark","wireshark"]'),
('zoom', 'Zoom Workplace', 'Zoom', 'collaboration', 'Video conferencing client', 'https://zoom.us/', '["windows","linux","macos"]', '["Zoom Workplace","Zoom","zoom"]'),
('slack', 'Slack', 'Salesforce', 'collaboration', 'Team collaboration client', 'https://slack.com/', '["windows","linux","macos"]', '["Slack","slack"]'),
('microsoft-teams', 'Microsoft Teams', 'Microsoft', 'collaboration', 'Team collaboration client', 'https://www.microsoft.com/microsoft-teams', '["windows","linux","macos"]', '["Microsoft Teams","Teams","Microsoft Teams classic"]'),
('docker-desktop', 'Docker Desktop', 'Docker', 'developer', 'Container desktop', 'https://www.docker.com/products/docker-desktop/', '["windows","macos"]', '["Docker Desktop"]'),
('anydesk', 'AnyDesk', 'AnyDesk', 'remote', 'Remote desktop access', 'https://anydesk.com/', '["windows","linux","macos"]', '["AnyDesk"]')
ON CONFLICT (app_key) DO NOTHING;

UPDATE roles
SET permissions = permissions || '["apps:read"]'::jsonb
WHERE jsonb_typeof(permissions) = 'array'
  AND NOT (permissions ? 'apps:read')
  AND name IN ('patch_operator', 'security_auditor');

UPDATE roles
SET permissions = permissions || '["apps:write"]'::jsonb
WHERE jsonb_typeof(permissions) = 'array'
  AND NOT (permissions ? 'apps:write')
  AND name = 'patch_operator';
