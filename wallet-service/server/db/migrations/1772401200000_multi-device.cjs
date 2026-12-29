/**
 * Multi-device wallets (wallet_backup_and_recovery.md v0.5; object_specs/wallet.md §5, §7.12).
 *
 *  - holder_devices replaces holder_accounts' single webauthn_* credential.
 *    No dual support (OQ-DEVICE-5, resolved 2026-12-13): existing credentials
 *    are copied into holder_devices with no device_wrapper (a v0.4 account has
 *    no wrapper; the client migrates on first unlock by PUTting a wrapper), then
 *    the old columns are dropped.
 *  - transfer_sessions: the transfer mailbox. Ciphertext only; the service
 *    never parses target_entry or mailbox_blob.
 *  - transfer_windows: 15-minute, one-add windows opened by a card-use check.
 *  - pending_security_actions: every delayed (72h) action, one row each.
 *  - backup_registrations: cancel_credential (+ its WebAuthn counter) and a
 *    soft-delete marker (a removal executes after 72h but recovery_windows keep
 *    a FK to the row).
 *  - recovery_windows: approved_at / approved_transfer_window_id (Process 2d early approval).
 *  - notification_jobs: no longer tied to a recovery window; holder_id lets
 *    security notifications (transfer window opened, device added...) share the queue.
 *  - auth_challenges: a 'security_action' purpose for backup-factor assertions.
 */

exports.shorthands = undefined;

exports.up = (pgm) => {
  pgm.createTable('holder_devices', {
    id: { type: 'uuid', primaryKey: true, default: pgm.func('gen_random_uuid()') },
    holder_id: { type: 'uuid', notNull: true, references: 'holder_accounts(id)', onDelete: 'CASCADE' },
    webauthn_credential_id: { type: 'text', notNull: true, unique: true },
    webauthn_public_key: { type: 'text', notNull: true }, // COSE, base64url
    webauthn_sign_count: { type: 'bigint', notNull: true, default: 0 },
    device_wrapper: { type: 'text' }, // opaque ciphertext; null until the client installs one (v0.4 migration)
    description: { type: 'text', notNull: true, default: '' },
    status: { type: 'text', notNull: true, default: 'active', check: "status IN ('active', 'suspended', 'removed')" },
    suspended_until: { type: 'timestamptz' },
    // The device that issued the removal which suspended this one (OQ-DEVICE-4: a restore suspends it too).
    suspended_by_device_id: { type: 'uuid', references: 'holder_devices(id)', onDelete: 'SET NULL' },
    added_via_transfer_id: { type: 'text' },
    added_at: { type: 'timestamptz', notNull: true, default: pgm.func('now()') },
    last_unlocked_at: { type: 'timestamptz' },
    removed_at: { type: 'timestamptz' },
  });
  pgm.createIndex('holder_devices', 'holder_id');

  pgm.sql(`
    INSERT INTO holder_devices (holder_id, webauthn_credential_id, webauthn_public_key, webauthn_sign_count, description, added_at)
    SELECT id, webauthn_credential_id, webauthn_public_key, webauthn_sign_count, 'Migrated device', created_at
    FROM holder_accounts
    WHERE webauthn_credential_id IS NOT NULL AND webauthn_public_key IS NOT NULL
  `);
  pgm.sql('DROP INDEX IF EXISTS holder_accounts_webauthn_credential_id_idx');
  pgm.dropColumns('holder_accounts', ['webauthn_credential_id', 'webauthn_public_key', 'webauthn_sign_count']);

  pgm.createTable('transfer_sessions', {
    transfer_id: { type: 'text', primaryKey: true }, // random 128-bit, base64url
    card_hash: { type: 'text' }, // null until authorized
    target_entry: { type: 'jsonb', notNull: true }, // opaque, MACed by the client
    device_add_authorization: { type: 'jsonb' }, // the signed DeviceAddAuthorization
    target_webauthn_credential_id: { type: 'text' },
    target_description: { type: 'text' },
    mailbox_blob: { type: 'text' }, // opaque ciphertext; deleted on first read
    releases_at: { type: 'timestamptz' },
    security_action_id: { type: 'uuid' },
    status: {
      type: 'text',
      notNull: true,
      default: 'open',
      check: "status IN ('open', 'authorized', 'released', 'completed', 'cancelled', 'expired')",
    },
    expires_at: { type: 'timestamptz', notNull: true },
    terminal_at: { type: 'timestamptz' },
    created_at: { type: 'timestamptz', notNull: true, default: pgm.func('now()') },
  });
  pgm.createIndex('transfer_sessions', 'card_hash');

  pgm.createTable('transfer_windows', {
    id: { type: 'uuid', primaryKey: true, default: pgm.func('gen_random_uuid()') },
    holder_id: { type: 'uuid', notNull: true, references: 'holder_accounts(id)', onDelete: 'CASCADE' },
    opened_at: { type: 'timestamptz', notNull: true, default: pgm.func('now()') },
    expires_at: { type: 'timestamptz', notNull: true },
    consumed_by: { type: 'text' }, // a transfer_id or 'recovery:<recovery_id>'
    consumed_at: { type: 'timestamptz' },
  });
  pgm.createIndex('transfer_windows', 'holder_id');

  pgm.createTable('pending_security_actions', {
    id: { type: 'uuid', primaryKey: true, default: pgm.func('gen_random_uuid()') },
    holder_id: { type: 'uuid', notNull: true, references: 'holder_accounts(id)', onDelete: 'CASCADE' },
    kind: {
      type: 'text',
      notNull: true,
      check: "kind IN ('device_add', 'device_removal_final', 'notification_channels_change', 'backup_removal')",
    },
    ref: { type: 'text', notNull: true }, // transfer_id, device_id or backup_id
    payload: { type: 'jsonb' }, // e.g. the new notification_channels
    execute_at: { type: 'timestamptz', notNull: true },
    status: { type: 'text', notNull: true, default: 'pending', check: "status IN ('pending', 'executed', 'cancelled')" },
    cancelled_by: { type: 'text' },
    created_at: { type: 'timestamptz', notNull: true, default: pgm.func('now()') },
    executed_at: { type: 'timestamptz' },
    cancelled_at: { type: 'timestamptz' },
  });
  pgm.createIndex('pending_security_actions', ['holder_id', 'status']);
  pgm.createIndex('pending_security_actions', ['status', 'execute_at']);

  pgm.addColumns('backup_registrations', {
    cancel_credential: { type: 'jsonb' }, // { webauthn_credential_id, webauthn_public_key }
    cancel_sign_count: { type: 'bigint', notNull: true, default: 0 },
    removed_at: { type: 'timestamptz' },
  });

  pgm.addColumns('recovery_windows', {
    approved_at: { type: 'timestamptz' },
    approved_transfer_window_id: { type: 'text' },
  });

  pgm.alterColumn('notification_jobs', 'recovery_id', { notNull: false });
  pgm.addColumns('notification_jobs', {
    holder_id: { type: 'uuid', references: 'holder_accounts(id)', onDelete: 'CASCADE' },
  });
  pgm.createIndex('notification_jobs', 'holder_id');
  pgm.sql(
    'ALTER TABLE notification_jobs ADD CONSTRAINT notification_jobs_subject_check CHECK (recovery_id IS NOT NULL OR holder_id IS NOT NULL)'
  );

  pgm.sql('ALTER TABLE auth_challenges DROP CONSTRAINT IF EXISTS auth_challenges_purpose_check');
  pgm.sql(
    "ALTER TABLE auth_challenges ADD CONSTRAINT auth_challenges_purpose_check CHECK (purpose IN ('account_creation', 'passkey_login', 'keyring_rotation', 'security_action'))"
  );
};

exports.down = (pgm) => {
  pgm.sql('ALTER TABLE auth_challenges DROP CONSTRAINT IF EXISTS auth_challenges_purpose_check');
  pgm.sql("DELETE FROM auth_challenges WHERE purpose = 'security_action'");
  pgm.sql(
    "ALTER TABLE auth_challenges ADD CONSTRAINT auth_challenges_purpose_check CHECK (purpose IN ('account_creation', 'passkey_login', 'keyring_rotation'))"
  );

  pgm.sql('ALTER TABLE notification_jobs DROP CONSTRAINT IF EXISTS notification_jobs_subject_check');
  pgm.sql('DELETE FROM notification_jobs WHERE recovery_id IS NULL');
  pgm.dropColumns('notification_jobs', ['holder_id']);
  pgm.alterColumn('notification_jobs', 'recovery_id', { notNull: true });

  pgm.dropColumns('recovery_windows', ['approved_at', 'approved_transfer_window_id']);
  pgm.dropColumns('backup_registrations', ['cancel_credential', 'cancel_sign_count', 'removed_at']);
  pgm.dropTable('pending_security_actions');
  pgm.dropTable('transfer_windows');
  pgm.dropTable('transfer_sessions');

  pgm.addColumns('holder_accounts', {
    webauthn_credential_id: { type: 'text' },
    webauthn_public_key: { type: 'text' },
    webauthn_sign_count: { type: 'bigint', notNull: true, default: 0 },
  });
  // Only the earliest active device survives a downgrade.
  pgm.sql(`
    UPDATE holder_accounts a SET
      webauthn_credential_id = d.webauthn_credential_id,
      webauthn_public_key = d.webauthn_public_key,
      webauthn_sign_count = d.webauthn_sign_count
    FROM (
      SELECT DISTINCT ON (holder_id) * FROM holder_devices WHERE status = 'active' ORDER BY holder_id, added_at
    ) d WHERE d.holder_id = a.id
  `);
  pgm.sql(
    'CREATE UNIQUE INDEX holder_accounts_webauthn_credential_id_idx ON holder_accounts(webauthn_credential_id) WHERE webauthn_credential_id IS NOT NULL'
  );
  pgm.dropTable('holder_devices');
};
