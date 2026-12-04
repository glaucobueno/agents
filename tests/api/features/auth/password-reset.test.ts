// "Forgot password" (docs/password-reset.md): the forgot route answers the same for any address and
// mails a link only to an account; the link sets a password once, expires, is voided by any other
// password change, ends every session, and is never interchangeable with a session cookie. Off
// unless mail is on AND PASSWORD_RESET_URL is set.

import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  test,
} from "bun:test";
import { Elysia } from "elysia";
import {
  mockFindFirst,
  mockFindUnique,
  mockUpdateMany,
  mockUser,
  prismaMock,
  resetPrismaMocks,
  setupPrismaMock,
} from "@/tests/utils/prisma-mock";

setupPrismaMock();
// The mail names the workspace; no branding row means the product's own name.
(prismaMock as unknown as Record<string, unknown>).appBranding = {
  findUnique: () => Promise.resolve(null),
};

const { authController } = await import("@/api/features/auth/auth.controller");
const { passwordResetController } = await import(
  "@/api/features/auth/password-reset.controller"
);
const {
  clearPasswordResetThrottle,
  PASSWORD_RESET_PURPOSE,
  requestPasswordReset,
} = await import("@/api/features/auth/password-reset.service");
const { hashPassword, verifyPassword } = await import(
  "@/api/features/auth/auth.service"
);
const { signActionToken } = await import("@/api/lib/action-token");
const { authPlugin, passwordFingerprint } = await import("@/api/lib/auth");
const { clearMailOutbox, mailOutbox } = await import("@/api/lib/mail");
const { isCredentialRequest } = await import("@/api/middlewares/rateLimit");
const { default: config } = await import("@/config");

const nativeGlobals = globalThis as unknown as {
  BunRequest: typeof Request;
  BunResponse: typeof Response;
};
const happyResponse = globalThis.Response;

const RESET_URL = "https://panel.example.com/reset-password";
const OLD_PASSWORD = "the-old-password";
const NEW_PASSWORD = "the-new-password";

let stored: string | null = null;

const app = new Elysia()
  .use(authPlugin)
  .post("/mint", async ({ setAuthCookie }) => ({
    token: await setAuthCookie(mockUser, stored),
  }))
  .use(authController)
  .use(passwordResetController);

const post = (path: string, body: unknown) =>
  app.handle(
    new nativeGlobals.BunRequest(`http://localhost${path}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    }),
  );

const me = (cookie?: string) =>
  app.handle(
    new nativeGlobals.BunRequest("http://localhost/auth/me", {
      headers: cookie ? { Cookie: cookie } : {},
    }),
  );

async function mintCookie(): Promise<string> {
  const res = await app.handle(
    new Request("http://localhost/mint", { method: "POST" }),
  );
  const { token } = (await res.json()) as { token: string };
  return token;
}

// The forgot route answers before the mail is sent; wait for the detached work.
async function settle() {
  for (let i = 0; i < 50; i++) await Bun.sleep(5);
}

function tokenFromMail(): string {
  const mail = mailOutbox.find((m) => m.to === mockUser.email);
  const match = mail?.text.match(/#token=([^\s]+)/);
  if (!match?.[1]) throw new Error("no reset link in the outbox");
  return decodeURIComponent(match[1]);
}

beforeAll(() => {
  (globalThis as { Response: typeof Response }).Response =
    nativeGlobals.BunResponse;
});

afterAll(() => {
  (globalThis as { Response: typeof Response }).Response = happyResponse;
});

beforeEach(async () => {
  resetPrismaMocks();
  clearMailOutbox();
  clearPasswordResetThrottle();
  config.passwordReset.url = RESET_URL;
  stored = await hashPassword(OLD_PASSWORD);
  const row = () => ({ ...mockUser, passwordHash: stored });
  mockFindFirst.mockImplementation(((args: { where: { email: unknown } }) =>
    Promise.resolve(
      JSON.stringify(args.where.email).includes(mockUser.email) ? row() : null,
    )) as never);
  mockFindUnique.mockImplementation(() => Promise.resolve(row()));
  mockUpdateMany.mockImplementation(((args: {
    where: { passwordHash: string | null };
    data: { passwordHash: string };
  }) => {
    if (args.where.passwordHash !== stored)
      return Promise.resolve({ count: 0 });
    stored = args.data.passwordHash;
    return Promise.resolve({ count: 1 });
  }) as never);
});

afterEach(() => {
  config.passwordReset.url = "";
});

describe("POST /auth/password/forgot", () => {
  test("answers the same for an unknown address and mails nothing", async () => {
    const known = await post("/auth/password/forgot", {
      email: mockUser.email,
    });
    const unknown = await post("/auth/password/forgot", {
      email: "nobody@example.com",
    });
    expect(known.status).toBe(200);
    expect(unknown.status).toBe(200);
    expect(await unknown.text()).toBe(await known.text());
    await settle();
    expect(mailOutbox.map((m) => m.to)).toEqual([mockUser.email]);
  });

  test("mails a link to PASSWORD_RESET_URL with the token in the fragment", async () => {
    await post("/auth/password/forgot", { email: mockUser.email });
    await settle();
    const mail = mailOutbox.find((m) => m.to === mockUser.email);
    expect(mail?.text).toContain(`${RESET_URL}#token=`);
    expect(mail?.html).toContain(`${RESET_URL}#token=`);
    expect(mail?.subject).toContain("fazer.ai agents");
  });

  test("a second request within a minute sends no second mail", async () => {
    await post("/auth/password/forgot", { email: mockUser.email });
    await post("/auth/password/forgot", { email: mockUser.email });
    await settle();
    expect(mailOutbox.filter((m) => m.to === mockUser.email)).toHaveLength(1);
  });

  test("five mails a day at most, one a minute", async () => {
    const start = Date.now();
    for (let i = 0; i < 7; i++) {
      await requestPasswordReset(mockUser.email, { now: start + i * 61_000 });
    }
    expect(mailOutbox.filter((m) => m.to === mockUser.email)).toHaveLength(5);
  });
});

describe("POST /auth/password/reset", () => {
  test("sets the new password once, then the same link answers 410", async () => {
    await requestPasswordReset(mockUser.email);
    const token = tokenFromMail();

    const first = await post("/auth/password/reset", {
      token,
      password: NEW_PASSWORD,
    });
    expect(first.status).toBe(200);
    expect(await verifyPassword(NEW_PASSWORD, stored ?? "")).toBe(true);
    // No session opened: the caller may be another origin, and signs in afterwards.
    expect(first.headers.getSetCookie()).toEqual([]);

    const again = await post("/auth/password/reset", {
      token,
      password: "yet-another-password",
    });
    expect(again.status).toBe(410);
    expect(await verifyPassword(NEW_PASSWORD, stored ?? "")).toBe(true);
  });

  test("ends every session signed under the old password", async () => {
    const cookie = `fazerai_auth_token=${await mintCookie()}`;
    expect(
      ((await (await me(cookie)).json()) as { user: unknown }).user,
    ).not.toBeNull();

    await requestPasswordReset(mockUser.email);
    const res = await post("/auth/password/reset", {
      token: tokenFromMail(),
      password: NEW_PASSWORD,
    });
    expect(res.status).toBe(200);
    expect(
      ((await (await me(cookie)).json()) as { user: unknown }).user,
    ).toBeNull();
  });

  test("an expired link answers 410", async () => {
    const token = await signActionToken(
      PASSWORD_RESET_PURPOSE,
      { sub: mockUser.id.toString(), pwd: passwordFingerprint(stored) ?? "" },
      30 * 60,
      { now: Date.now() - 31 * 60 * 1000 },
    );
    const res = await post("/auth/password/reset", {
      token,
      password: NEW_PASSWORD,
    });
    expect(res.status).toBe(410);
  });

  test("a link issued before another password change answers 410", async () => {
    await requestPasswordReset(mockUser.email);
    const token = tokenFromMail();
    stored = await hashPassword("changed-in-settings");
    const res = await post("/auth/password/reset", {
      token,
      password: NEW_PASSWORD,
    });
    expect(res.status).toBe(410);
  });

  test("a session cookie is not a reset token, and a reset token is not a session", async () => {
    const session = await mintCookie();
    const asReset = await post("/auth/password/reset", {
      token: session,
      password: NEW_PASSWORD,
    });
    expect(asReset.status).toBe(410);

    await requestPasswordReset(mockUser.email);
    const asSession = await me(`fazerai_auth_token=${tokenFromMail()}`);
    expect(((await asSession.json()) as { user: unknown }).user).toBeNull();
  });

  test("a Google-only account can set a password, once", async () => {
    stored = null;
    await requestPasswordReset(mockUser.email);
    const token = tokenFromMail();
    const res = await post("/auth/password/reset", {
      token,
      password: NEW_PASSWORD,
    });
    expect(res.status).toBe(200);
    expect(await verifyPassword(NEW_PASSWORD, stored ?? "")).toBe(true);
    const again = await post("/auth/password/reset", {
      token,
      password: NEW_PASSWORD,
    });
    expect(again.status).toBe(410);
  });

  test("refuses a short password before looking at the token", async () => {
    const res = await post("/auth/password/reset", {
      token: "x",
      password: "short",
    });
    expect(res.status).toBe(422);
  });
});

describe("off unless mail and PASSWORD_RESET_URL are both set", () => {
  test("without the URL: both routes 404, no mail, no link in /auth/me", async () => {
    config.passwordReset.url = "";
    expect(
      (await post("/auth/password/forgot", { email: mockUser.email })).status,
    ).toBe(404);
    expect(
      (
        await post("/auth/password/reset", {
          token: "x",
          password: NEW_PASSWORD,
        })
      ).status,
    ).toBe(404);
    await settle();
    expect(mailOutbox).toHaveLength(0);
    const body = (await (await me()).json()) as {
      providers: Record<string, unknown>;
    };
    expect(body.providers.passwordReset).toBeUndefined();
  });

  test("without mail: off too", async () => {
    const enabled = config.mail.enabled;
    (config.mail as { enabled: boolean }).enabled = false;
    try {
      expect(
        (await post("/auth/password/forgot", { email: mockUser.email })).status,
      ).toBe(404);
    } finally {
      (config.mail as { enabled: boolean }).enabled = enabled;
    }
  });

  test("on: /auth/me hands the console the page to link to", async () => {
    const body = (await (await me()).json()) as {
      providers: { passwordReset?: { url: string } };
    };
    expect(body.providers.passwordReset).toEqual({ url: RESET_URL });
  });
});

test("both routes spend the credential rate-limit budget", () => {
  for (const path of [
    "/api/auth/password/forgot",
    "/api/auth/password/reset",
  ]) {
    expect(
      isCredentialRequest(
        new Request(`http://localhost${path}`, { method: "POST" }),
      ),
    ).toBe(true);
  }
});
