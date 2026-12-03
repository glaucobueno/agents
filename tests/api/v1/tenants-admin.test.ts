import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { PrismaPg } from "@prisma/adapter-pg";
import { PrismaClient } from "@/../generated/prisma/client";
import {
  createTenant,
  deleteTenant,
  updateTenant,
} from "@/api/v1/tenants.admin.service";
import {
  AppError,
  ConflictError,
  ForbiddenError,
  NotFoundError,
  ProEditionError,
} from "@/lib/errors";
import type { TenantContext } from "@/lib/tenancy";
import { dbProbeFailed } from "@/tests/db-gate";

// Tenant create/update in tenants.admin.service: who may call them, what they write, which trail the
// audit row joins. Delete is still the stub.

const fleet: TenantContext = {
  tenantId: null,
  userId: null,
  role: "SUPER_ADMIN",
  actorType: "api_key",
};
const adminOf = (tenantId: bigint): TenantContext => ({
  tenantId,
  userId: null,
  role: "TENANT_ADMIN",
});

describe("tenant mutations (no DB)", () => {
  test("createTenant refuses anyone but a SUPER_ADMIN", async () => {
    const err = await createTenant(adminOf(1n), { name: "x", slug: "x" }).catch(
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(ForbiddenError);
  });

  test("createTenant refuses a slug that is not URL/DNS-safe before reaching the database", async () => {
    const err = await createTenant(fleet, {
      name: "x",
      slug: "Not A Slug",
    }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(AppError);
    expect((err as AppError).statusCode).toBe(422);
  });

  test("updateTenant refuses an empty patch", async () => {
    const err = await updateTenant(fleet, 1n, {}).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(AppError);
    expect((err as AppError).translationKey).toBe("errors.noUpdatableFields");
  });

  test("deleteTenant is still the stub", async () => {
    const err = await deleteTenant(fleet, 1n).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ProEditionError);
  });
});

const appUrl = process.env.TEST_APP_DATABASE_URL;
const suUrl = process.env.MIGRATION_DATABASE_URL;
let dbUp = false;
let su: PrismaClient | undefined;
let app: PrismaClient | undefined;
if (appUrl && suUrl) {
  try {
    su = new PrismaClient({
      adapter: new PrismaPg({ connectionString: suUrl }),
    });
    await su.$queryRaw`SELECT 1`;
    app = new PrismaClient({
      adapter: new PrismaPg({ connectionString: appUrl }),
    });
    await app.$queryRaw`SELECT 1`;
    dbUp = true;
  } catch (err) {
    dbUp = dbProbeFailed(err);
  }
}
const appDb = app as PrismaClient;
const suDb = su as PrismaClient;

describe.skipIf(!dbUp)("tenant mutations (DB)", () => {
  const prefix = `tadmin-${process.pid}`;
  let a = 0n;
  let b = 0n;

  beforeAll(async () => {
    a = (
      await suDb.tenant.create({ data: { name: "TA", slug: `${prefix}-a` } })
    ).id;
    b = (
      await suDb.tenant.create({ data: { name: "TB", slug: `${prefix}-b` } })
    ).id;
  });

  afterAll(async () => {
    const rows = await suDb.tenant.findMany({
      where: { slug: { startsWith: prefix } },
      select: { id: true },
    });
    for (const { id } of rows) {
      // The fleet-level rows (tenant_id NULL) do not cascade with the tenant.
      await suDb.$executeRawUnsafe(
        `DELETE FROM audit_logs WHERE target = 'tenant:${id}'`,
      );
      await suDb.$executeRawUnsafe(`DELETE FROM tenants WHERE id = ${id}`);
    }
    await suDb.$disconnect();
    await appDb.$disconnect();
  });

  const auditRows = (id: bigint | string, action: string) =>
    suDb.auditLog.findMany({
      where: { target: `tenant:${id}`, action },
      select: { tenantId: true, actorType: true, before: true, after: true },
    });

  test("a SUPER_ADMIN creates a tenant, with a fleet-level audit row", async () => {
    const slug = `${prefix}-new`;
    const t = await createTenant(fleet, { name: "New Co", slug }, appDb);
    expect(t.name).toBe("New Co");
    expect(t.slug).toBe(slug);
    expect(t.demoMode).toBe(false);
    const row = await suDb.tenant.findUnique({ where: { slug } });
    expect(row?.id.toString()).toBe(t.id);
    const audit = await auditRows(t.id, "tenant.create");
    expect(audit).toHaveLength(1);
    expect(audit[0]?.tenantId).toBeNull();
    expect(audit[0]?.actorType).toBe("api_key");
    expect(audit[0]?.after).toEqual({ name: "New Co", slug });
  });

  test("a selector in the context is not looked up by a fleet create", async () => {
    const slug = `${prefix}-sel`;
    const t = await createTenant(
      { ...fleet, tenantId: 999_999_999_999n },
      { name: "Sel", slug },
      appDb,
    );
    expect(t.slug).toBe(slug);
  });

  test("a slug already in use answers 409 tenantSlugInUse and creates nothing", async () => {
    const before = await suDb.tenant.count();
    const err = await createTenant(
      fleet,
      { name: "Dup", slug: `${prefix}-a` },
      appDb,
    ).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ConflictError);
    expect((err as ConflictError).statusCode).toBe(409);
    expect((err as ConflictError).translationKey).toBe(
      "errors.tenantSlugInUse",
    );
    expect(await suDb.tenant.count()).toBe(before);
  });

  test("a TENANT_ADMIN renames its own tenant, audited on that tenant's trail", async () => {
    const t = await updateTenant(adminOf(a), a, { name: "TA renamed" }, appDb);
    expect(t.name).toBe("TA renamed");
    const audit = await auditRows(a, "tenant.update");
    expect(audit).toHaveLength(1);
    expect(audit[0]?.tenantId).toBe(a);
    expect(audit[0]?.before).toEqual({ name: "TA" });
    expect(audit[0]?.after).toEqual({ name: "TA renamed" });
  });

  test("a TENANT_ADMIN cannot rename another tenant: 404, nothing written", async () => {
    const err = await updateTenant(
      adminOf(a),
      b,
      { name: "Hijack" },
      appDb,
    ).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(NotFoundError);
    const row = await suDb.tenant.findUnique({ where: { id: b } });
    expect(row?.name).toBe("TB");
    expect(await auditRows(b, "tenant.update")).toHaveLength(0);
  });

  test("a SUPER_ADMIN renames any tenant, audited on the changed tenant's trail", async () => {
    const t = await updateTenant(
      { ...fleet, tenantId: a },
      b,
      { name: "TB renamed" },
      appDb,
    );
    expect(t.name).toBe("TB renamed");
    const audit = await auditRows(b, "tenant.update");
    expect(audit).toHaveLength(1);
    expect(audit[0]?.tenantId).toBe(b);
  });

  test("renaming to the current name writes no audit row", async () => {
    const before = (await auditRows(b, "tenant.update")).length;
    const t = await updateTenant(fleet, b, { name: "TB renamed" }, appDb);
    expect(t.name).toBe("TB renamed");
    expect(await auditRows(b, "tenant.update")).toHaveLength(before);
  });

  test("a SUPER_ADMIN updating a tenant that does not exist gets 404", async () => {
    const err = await updateTenant(
      fleet,
      999_999_999_999n,
      { name: "Ghost" },
      appDb,
    ).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(NotFoundError);
  });
});
