/**
 * Notification content templates (implementation-plan.md §Step 3.3,
 * §wallet_backup_and_recovery.md Process 2a/2b Step 2-3). Two distinct
 * templates per the spec: cancellation-instruction templates for the
 * holder's own channels, and a third-party-alert template for the
 * secondary contact — who should never receive cancellation instructions
 * for an account that isn't theirs.
 */

export type SecurityNotificationKind =
  | 'recovery_approved'
  | 'transfer_window_opened'
  | 'device_add_authorized'
  | 'device_add_cancelled'
  | 'device_added'
  | 'device_suspended'
  | 'device_restored'
  | 'device_removed'
  | 'device_removal_final'
  | 'device_add_reversed'
  | 'security_action_pending'
  | 'security_action_cancelled'
  | 'security_action_executed'
  | 'service_secret_rotated'
  | 'keyring_replaced'
  | 'recovery_replaced'
  | 'recovery_cancelled'
  | 'recovery_cancelled_backup_removed';

export type NotificationKind = 'recovery_initiated' | 'cancellation_confirmed' | SecurityNotificationKind;

export function isSecurityNotificationKind(kind: NotificationKind): kind is SecurityNotificationKind {
  return kind !== 'recovery_initiated' && kind !== 'cancellation_confirmed';
}

/**
 * Facts a security notice may mention (wallet_backup_and_recovery.md v0.5: time,
 * target device description, `releases_at`, how to cancel). Nothing here is
 * secret, and nothing identifies a device beyond the holder-supplied description.
 */
export interface SecurityNoticeDetails {
  occurred_at: string;
  /** Holder-supplied device description, e.g. "Chrome on Windows". Not verified. */
  device_description?: string;
  releases_at?: string;
  /** Pending security action id, the handle `POST /security-actions/{id}/cancel` takes. */
  security_action_id?: string;
  /** Last moment a transfer window / restore / reversal is available. */
  until?: string;
  /** What a delayed action will do, in words (e.g. "Remove a backup registration"). */
  action_summary?: string;
  recovery_id?: string;
}

const SECURITY_HEADLINES: Record<SecurityNotificationKind, string> = {
  recovery_approved: 'A pending wallet recovery was approved early from one of your devices',
  transfer_window_opened: 'A transfer window was opened',
  device_add_authorized: 'A new device was authorized',
  device_add_cancelled: 'A pending device add was cancelled',
  device_added: 'A new device was added',
  device_suspended: 'A device was suspended',
  device_restored: 'A suspended device was restored',
  device_removed: 'A device was removed',
  device_removal_final: 'A device removal became final',
  device_add_reversed: 'A device add was reversed',
  security_action_pending: 'A security change is waiting for its 72-hour delay',
  security_action_cancelled: 'A pending security change was cancelled',
  security_action_executed: 'A security change took effect',
  service_secret_rotated: 'Your wallet was re-registered after a recovery',
  keyring_replaced: "Your wallet's encrypted keyring was replaced",
  recovery_replaced: 'A pending wallet recovery was replaced by a new one',
  recovery_cancelled: 'A pending wallet recovery was cancelled because your wallet was re-registered',
  recovery_cancelled_backup_removed: 'A wallet recovery was cancelled because its backup was removed',
};

/**
 * Text for a security notice. `holder` goes to the holder's own channels and
 * says how to cancel or reverse; `contact` is for a secondary contact, who
 * must never receive cancellation handles for an account that isn't theirs.
 */
export function securityNoticeContent(
  kind: SecurityNotificationKind,
  d: SecurityNoticeDetails
): { subject: string; holder: string; contact: string } {
  const headline = SECURITY_HEADLINES[kind];
  const facts: string[] = [`${headline} (${d.occurred_at}).`];
  if (d.device_description) facts.push(`Device: ${d.device_description}.`);
  if (d.action_summary) facts.push(`Change: ${d.action_summary}.`);
  if (d.releases_at) facts.push(`It takes effect at ${d.releases_at}.`);
  const holder = [...facts];
  switch (kind) {
    case 'transfer_window_opened':
      holder.push(`The window allows one device to be added immediately${d.until ? ` until ${d.until}` : ''}. If this was not you, treat your wallet as compromised.`);
      break;
    case 'device_add_authorized':
      if (d.security_action_id) holder.push(`If this was not you, cancel it before then: action ${d.security_action_id}, from another device or with a backup factor.`);
      holder.push(`After it completes, a backup factor can reverse the add${d.until ? ` until ${d.until}` : ' for 7 days'}.`);
      break;
    case 'security_action_pending':
      if (d.security_action_id) holder.push(`If this was not you, cancel it before then: action ${d.security_action_id}, from another device or with a backup factor.`);
      break;
    case 'device_added':
      holder.push(`A backup factor can reverse this add${d.until ? ` until ${d.until}` : ' for 7 days'}.`);
      break;
    case 'device_suspended':
      holder.push(`It can no longer unlock the wallet. A backup factor can restore it${d.until ? ` until ${d.until}` : ''}; after that the removal is final.`);
      break;
    case 'recovery_approved':
      holder.push('The recovery can now complete immediately and can no longer be cancelled.');
      break;
    case 'service_secret_rotated':
      holder.push('Every other device was removed and can no longer unlock the wallet, and every pending security change (device adds and removals, backup additions and removals, notification-channel changes) was cancelled. If this was not you, your wallet is compromised: follow the compromise steps for your primary card.');
      break;
    case 'recovery_replaced':
      holder.push(
        `The backup factor was presented again, so the earlier recovery${d.recovery_id ? ` (${d.recovery_id})` : ''} was cancelled and a new one started on the device that presented it; its 72 hours start again. If this was not you, someone holds that backup factor: cancel the new recovery with a different backup factor and replace this one.`
      );
      break;
    case 'recovery_cancelled':
      holder.push(
        `${d.recovery_id ? `Recovery ${d.recovery_id}` : 'The recovery'} can no longer complete. If you started it, start a new recovery. If you did not just re-register your wallet, your wallet is compromised: follow the compromise steps for your primary card.`
      );
      break;
    case 'recovery_cancelled_backup_removed':
      holder.push(
        `${d.recovery_id ? `Recovery ${d.recovery_id}` : 'The recovery'} was started with a backup that has now been removed, so it can no longer complete. If you started it, start a new recovery with another backup.`
      );
      break;
    case 'keyring_replaced':
      holder.push('A device on your wallet uploaded a new encrypted keyring. Your devices and backups are unchanged. If you did not just change your wallet, treat that device as compromised: remove it and follow the compromise steps for your primary card.');
      break;
    default:
      break;
  }
  return { subject: headline, holder: holder.join('\n'), contact: `${facts.join(' ')} No action is required from you.` };
}


export interface NotificationContext {
  recoveryId: string;
  method: 'synced_passkey' | 'yubikey' | 'paper';
  initiatedAt: Date;
  cancellationCode: string; // recovery_id, base64url — same value used as the cancel challenge (Step 3.4)
}

const METHOD_LABEL: Record<NotificationContext['method'], string> = {
  synced_passkey: 'synced passkey',
  yubikey: 'YubiKey',
  paper: 'paper recovery code',
};

export function emailContent(kind: NotificationKind, ctx: NotificationContext): { subject: string; body: string } {
  const methodLabel = METHOD_LABEL[ctx.method];
  if (kind === 'recovery_initiated') {
    return {
      subject: 'Wallet recovery initiated — action required if this was not you',
      body: [
        `A wallet recovery was initiated at ${ctx.initiatedAt.toISOString()} using your ${methodLabel}.`,
        `If you did not initiate this, cancel it within 72 hours using this code: ${ctx.cancellationCode}`,
        `If you do not cancel, your wallet will be released for recovery after the 72-hour window.`,
      ].join('\n'),
    };
  }
  return {
    subject: 'Wallet recovery cancelled',
    body: [
      `The wallet recovery initiated at ${ctx.initiatedAt.toISOString()} has been cancelled.`,
      `If you did not request this cancellation, your account credentials may be compromised.`,
    ].join('\n'),
  };
}

export function smsContent(kind: NotificationKind, ctx: NotificationContext): string {
  if (kind === 'recovery_initiated') {
    return `Wallet recovery started via ${ctx.method}. Not you? Cancel within 72h: ${ctx.cancellationCode}`;
  }
  return `Wallet recovery cancelled. If this wasn't you, your account may be compromised.`;
}

export function webhookPayload(kind: NotificationKind, ctx: NotificationContext): Record<string, unknown> {
  return {
    kind,
    recovery_id: ctx.recoveryId,
    method: ctx.method,
    initiated_at: ctx.initiatedAt.toISOString(),
  };
}

/** Third-party alert — informational only, no cancellation instructions (this isn't the secondary contact's account). */
export function secondaryContactContent(
  kind: NotificationKind,
  contactName: string,
  ctx: NotificationContext
): { subject: string; body: string } {
  const methodLabel = METHOD_LABEL[ctx.method];
  if (kind === 'recovery_initiated') {
    return {
      subject: 'Wallet recovery alert',
      body: `${contactName}, you're registered as a secondary contact. A wallet recovery using ${methodLabel} was initiated at ${ctx.initiatedAt.toISOString()}. No action is required from you.`,
    };
  }
  return {
    subject: 'Wallet recovery cancelled',
    body: `${contactName}, the wallet recovery initiated at ${ctx.initiatedAt.toISOString()} has been cancelled.`,
  };
}
