import type { PrismaClient } from "@/../generated/prisma/client";
import logger from "@/api/lib/logger";
import basePrisma from "@/api/lib/prisma";
import {
  ConflictError,
  ForbiddenError,
  NotFoundError,
  ProEditionError,
} from "@/lib/errors";
import { isUniqueViolation } from "@/lib/pg-error";
import {
  asSuperAdminOn,
  runScopedOn,
  type ScopedDb,
  type TenantContext,
} from "@/lib/tenancy";
import { armLedgerSums } from "@/modules/analytics/ledger-sums";
import { auditMutationOn } from "@/modules/audit/service";
import { emitOutbound } from "@/modules/webhooks/outbound/service";
import {
  assertTenantCreatable,
  assertTenantUpdatable,
  TENANT_SELECT,
  type TenantCreate,
  type TenantDto,
  type TenantUpdate,
  toDto,
} from "./tenants.service";

// Tenant create/update. Delete is still a stub that refuses with a 403 the client turns into an
// upgrade prompt.

// Provisions a tenant row (what /setup does for the first one) under the fleet role, which the tenant
// INSERT needs to pass RLS. SUPER_ADMIN only: the controller and the MCP tool gate it too, and a
// selector in the context is never looked up. The audit row is fleet-level (tenant_id NULL).
export async function createTenant(
  ctx: TenantContext,
  input: TenantCreate,
  base: PrismaClient = basePrisma,
): Promise<TenantDto> {
  if (ctx.role !== "SUPER_ADMIN") throw new ForbiddenError();
  const data = assertTenantCreatable(input);
  let created: TenantDto;
  try {
    created = await asSuperAdminOn(base, async (db) => {
      const row = await db.tenant.create({
        data: { name: data.name, slug: data.slug },
        select: TENANT_SELECT,
      });
      await auditMutationOn(db, ctx, null, {
        action: "tenant.create",
        target: `tenant:${row.id}`,
        after: { name: row.name, slug: row.slug },
      });
      return toDto(row);
    });
  } catch (e) {
    if (isUniqueViolation(e)) {
      throw new ConflictError(
        "tenant slug already in use",
        "errors.tenantSlugInUse",
        "slug",
      );
    }
    throw e;
  }
  // biome-ignore lint/plugin/no-bigint-cast: the id of the tenant row created just above.
  const id = BigInt(created.id);
  // Best-effort, after the commit. The event is emitted in the NEW tenant's scope: under the fleet
  // role every tenant's subscriptions are visible, and the event would reach all of them.
  void runScopedOn(base, { ...ctx, tenantId: id }, (db: ScopedDb) =>
    emitOutbound(db, id, "tenant.created", {
      tenant_id: created.id,
      slug: created.slug,
    }),
  ).catch((err) =>
    logger.warn(
      { tenantId: created.id, err },
      "tenant.created emit failed for a new tenant",
    ),
  );
  armLedgerSums(id, base);
  return created;
}

// Renames a tenant. A SUPER_ADMIN may update any tenant (fleet role); anyone else only their own,
// under RLS, and another id answers 404 so the route is no oracle for which tenants exist. The audit
// row joins the CHANGED tenant's trail, and only when the name actually changed.
export async function updateTenant(
  ctx: TenantContext,
  id: bigint,
  patch: TenantUpdate,
  base: PrismaClient = basePrisma,
): Promise<TenantDto> {
  const data = assertTenantUpdatable(patch);
  const notFound = () =>
    new NotFoundError("Tenant not found", "errors.tenantNotFound");
  const apply = async (db: ScopedDb): Promise<TenantDto> => {
    const current = await db.tenant.findFirst({
      where: { id },
      select: TENANT_SELECT,
    });
    if (!current) throw notFound();
    if (data.name === undefined || data.name === current.name) {
      return toDto(current);
    }
    const row = await db.tenant.update({
      where: { id },
      data: { name: data.name },
      select: TENANT_SELECT,
    });
    await auditMutationOn(db, ctx, id, {
      action: "tenant.update",
      target: `tenant:${id}`,
      before: { name: current.name },
      after: { name: row.name },
    });
    return toDto(row);
  };
  if (ctx.role === "SUPER_ADMIN") return asSuperAdminOn(base, apply);
  if (ctx.tenantId !== id) throw notFound();
  return runScopedOn(base, ctx, apply);
}

export async function deleteTenant(
  _ctx: TenantContext,
  _id: bigint,
  _base?: PrismaClient,
): Promise<void> {
  throw new ProEditionError();
}
