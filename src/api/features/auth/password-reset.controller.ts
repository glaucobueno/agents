import { Elysia, t } from "elysia";
import {
  isPasswordResetEnabled,
  PasswordResetInvalidError,
  requestPasswordReset,
  resetPassword,
} from "@/api/features/auth/password-reset.service";
import { closeUserSockets } from "@/api/features/realtime/realtime.service";
import { translate } from "@/api/lib/i18n";
import logger from "@/api/lib/logger";
import { doc, errors } from "@/api/lib/openapi";
import { WS_CLOSE } from "@/api/lib/realtime";

// Public, cookie-less routes (docs/password-reset.md). Both are in the credential rate-limit bucket.
// Off (no mail or no PASSWORD_RESET_URL), both answer as routes that do not exist.
export const passwordResetController = new Elysia({
  prefix: "/auth/password",
  tags: ["Auth"],
})
  .post(
    "/forgot",
    ({ body, set }) => {
      if (!isPasswordResetEnabled()) {
        set.status = 404;
        return { error: "Not found" };
      }
      // Answered before any lookup: neither the body nor the timing tells whether the address has an
      // account. The work runs on, detached; a failure is logged without the address.
      void requestPasswordReset(body.email).catch((error: unknown) => {
        logger.warn(
          { error: error instanceof Error ? error.message : String(error) },
          "Password reset mail failed",
        );
      });
      return { success: true };
    },
    {
      body: t.Object({
        email: t.String({
          format: "email",
          maxLength: 320,
          description: "The account's email address.",
        }),
      }),
      detail: {
        ...doc(
          "Request a password reset",
          "Mails a single-use reset link valid for 30 minutes when the address belongs to an account. Always answers the same, whether or not it does. 404 when the feature is off.",
        ),
        security: [],
      },
      response: errors(404, 422),
    },
  )
  .post(
    "/reset",
    async ({ body, set }) => {
      if (!isPasswordResetEnabled()) {
        set.status = 404;
        return { error: "Not found" };
      }
      try {
        const userId = await resetPassword(body.token, body.password);
        closeUserSockets(userId, WS_CLOSE.CREDENTIALS_CHANGED);
      } catch (error) {
        if (error instanceof PasswordResetInvalidError) {
          set.status = 410;
          return {
            error: translate(
              "errors.passwordResetInvalid",
              "This reset link is invalid or has expired. Ask for a new one.",
            ),
          };
        }
        throw error;
      }
      return { success: true };
    },
    {
      body: t.Object({
        token: t.String({
          minLength: 1,
          maxLength: 2048,
          description: "The token from the reset link's #token= fragment.",
        }),
        password: t.String({
          minLength: 8,
          maxLength: 256,
          description: "The new password (minimum 8 characters).",
        }),
      }),
      detail: {
        ...doc(
          "Reset the password",
          "Stores a new password from a reset link and signs out every session of the account. Opens no session: sign in afterwards. 410 when the link is invalid, expired or already used; 404 when the feature is off.",
        ),
        security: [],
      },
      response: errors(404, 410, 422),
    },
  );
