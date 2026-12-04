import { getUserByEmail, hashPassword } from "@/api/features/auth/auth.service";
import { getGlobalBranding } from "@/api/features/branding/branding.service";
import { signActionToken, verifyActionToken } from "@/api/lib/action-token";
import { passwordFingerprint } from "@/api/lib/auth";
import { currentLocale, type Locale } from "@/api/lib/i18n";
import { sendMail } from "@/api/lib/mail";
import { renderEmail } from "@/api/lib/mail/layout";
import prisma from "@/api/lib/prisma";
import config from "@/config";
import { resolveBrandName } from "@/lib/branding";
import { parseDbId } from "@/lib/db-id";

// "Forgot password", built only from pieces the edition already has: an action token (its own key,
// derived from JWT_SECRET) carries the user id and the `passwordFingerprint` of the hash it was
// issued under. The reset is accepted only while that fingerprint still matches the stored hash, so
// the link works once, and any other password change (Settings, `bun set-admin`, another reset)
// voids it. Nothing is stored. Opt-in: on only with mail configured AND PASSWORD_RESET_URL set
// (docs/password-reset.md).

export const PASSWORD_RESET_PURPOSE = "password-reset";
export const PASSWORD_RESET_TTL_SECONDS = 30 * 60;
// Per address, on top of the per-IP credential bucket: one mail a minute, five a day. In memory, per
// replica: a restart forgets it, which costs at most one extra round of mails.
const MIN_INTERVAL_MS = 60_000;
const DAILY_CAP = 5;
const DAY_MS = 24 * 60 * 60 * 1000;
const MAX_TRACKED_ADDRESSES = 10_000;
const sentAt = new Map<string, number[]>();

export function isPasswordResetEnabled(): boolean {
  return config.mail.enabled && config.passwordReset.url !== "";
}

// Test hook: forget the per-address history.
export function clearPasswordResetThrottle() {
  sentAt.clear();
}

function takeSendSlot(address: string, now: number): boolean {
  const recent = (sentAt.get(address) ?? []).filter((t) => now - t < DAY_MS);
  const last = recent[recent.length - 1];
  if (
    (last !== undefined && now - last < MIN_INTERVAL_MS) ||
    recent.length >= DAILY_CAP
  ) {
    sentAt.set(address, recent);
    return false;
  }
  if (!sentAt.has(address) && sentAt.size >= MAX_TRACKED_ADDRESSES) {
    // Bounded memory: drop the oldest tracked address (Map keeps insertion order).
    const oldest = sentAt.keys().next().value;
    if (oldest !== undefined) sentAt.delete(oldest);
  }
  recent.push(now);
  sentAt.set(address, recent);
  return true;
}

const COPY: Record<
  Locale,
  {
    subject: (brand: string) => string;
    preheader: string;
    heading: string;
    body: string;
    button: string;
    expiry: string;
    footer: string;
  }
> = {
  en: {
    subject: (brand) => `Reset your ${brand} password`,
    preheader: "A link to choose a new password, valid for 30 minutes.",
    heading: "Reset your password",
    body: "Someone asked to reset the password of this account. Choose a new one with the button below.",
    button: "Choose a new password",
    expiry:
      "The link works once and expires in 30 minutes. If you did not ask for it, ignore this message: your password stays as it is.",
    footer:
      "You got this message because a password reset was requested for this address.",
  },
  "pt-BR": {
    subject: (brand) => `Redefina sua senha do ${brand}`,
    preheader: "Um link para escolher uma senha nova, válido por 30 minutos.",
    heading: "Redefina sua senha",
    body: "Alguém pediu para redefinir a senha desta conta. Escolha uma nova pelo botão abaixo.",
    button: "Escolher senha nova",
    expiry:
      "O link vale uma vez só e expira em 30 minutos. Se não foi você, ignore esta mensagem: sua senha continua a mesma.",
    footer:
      "Você recebeu esta mensagem porque alguém pediu a redefinição de senha deste endereço.",
  },
};

// Mails a reset link when the address belongs to an account. Says nothing either way: the route
// answers before calling this, and this function returns the same nothing for an unknown address, a
// throttled one, or a disabled feature. Mail failures throw to the caller, which only logs.
export async function requestPasswordReset(
  email: string,
  { now = Date.now() }: { now?: number } = {},
): Promise<void> {
  if (!isPasswordResetEnabled()) return;
  const user = await getUserByEmail(email.trim());
  if (!user) return;
  if (!takeSendSlot(user.email.toLowerCase(), now)) return;

  const pwd = passwordFingerprint(user.passwordHash);
  const token = await signActionToken(
    PASSWORD_RESET_PURPOSE,
    { sub: user.id.toString(), ...(pwd ? { pwd } : {}) },
    PASSWORD_RESET_TTL_SECONDS,
    { now },
  );
  // In the fragment: never sent to a server, so it reaches no access log and no Referer.
  const url = `${config.passwordReset.url}#token=${encodeURIComponent(token)}`;
  const brandName = resolveBrandName(await getGlobalBranding());
  const copy = COPY[currentLocale()];
  const rendered = renderEmail({
    subject: copy.subject(brandName),
    brandName,
    preheader: copy.preheader,
    blocks: [
      { type: "heading", text: copy.heading },
      { type: "paragraph", text: copy.body },
      { type: "button", label: copy.button, url },
      { type: "note", text: copy.expiry },
    ],
    footer: copy.footer,
  });
  await sendMail({
    to: user.email,
    ...rendered,
    idempotencyKey: `password-reset:${user.id}:${Math.floor(now / 1000)}`,
  });
}

// Malformed, forged, expired, already used, or voided by another password change: one answer.
export class PasswordResetInvalidError extends Error {
  constructor() {
    super("The password reset link is invalid or has expired");
    this.name = "PasswordResetInvalidError";
  }
}

// Stores the new password and returns the user id. The new hash ends every session of the account
// (sessions carry the fingerprint of the hash they were signed under). Opens no session.
export async function resetPassword(
  token: string,
  newPassword: string,
  { now }: { now?: number } = {},
): Promise<bigint> {
  const claims = await verifyActionToken(PASSWORD_RESET_PURPOSE, token, {
    now,
  });
  const userId = claims ? parseDbId(claims.sub) : null;
  if (!claims || userId === null) throw new PasswordResetInvalidError();
  const row = await prisma.user.findUnique({
    where: { id: userId },
    select: { passwordHash: true },
  });
  if (!row) throw new PasswordResetInvalidError();
  const issuedUnder = typeof claims.pwd === "string" ? claims.pwd : undefined;
  if (issuedUnder !== passwordFingerprint(row.passwordHash)) {
    throw new PasswordResetInvalidError();
  }
  const passwordHash = await hashPassword(newPassword);
  // Compare-and-swap on the hash the token was checked against: two resets racing on one link
  // cannot both land.
  const { count } = await prisma.user.updateMany({
    where: { id: userId, passwordHash: row.passwordHash },
    data: { passwordHash },
  });
  if (count !== 1) throw new PasswordResetInvalidError();
  return userId;
}
