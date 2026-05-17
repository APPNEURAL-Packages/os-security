export interface RequestActor {
  tenantId: string;
  userId: string;
  role: string;
  permissions?: string[];
}

export type PermissionMap = Record<string, string[]>;

const defaultPermissionsByRole: PermissionMap = {
  owner: ["*"],
  admin: ["*"],
  operator: ["*.view", "*.create", "*.update"],
  manager: ["*.view", "*.create", "*.update", "*.approve"],
  auditor: ["*.view", "*.audit.view"],
  viewer: ["*.view"]
};

export function isRole(value: unknown, permissionMap: PermissionMap = defaultPermissionsByRole): value is string {
  return Object.prototype.hasOwnProperty.call(permissionMap, String(value));
}

export function getPermissions(role: string, permissionMap: PermissionMap = defaultPermissionsByRole): string[] {
  return permissionMap[role] ?? [];
}

export function hasPermission(role: string, requiredPermission?: string, permissionMap: PermissionMap = defaultPermissionsByRole): boolean {
  if (!requiredPermission) return true;
  const rolePermissions = permissionMap[role] ?? [];
  return rolePermissions.some((permission) => matchesPermission(permission, requiredPermission));
}

export function requirePermission(role: string, requiredPermission?: string, permissionMap: PermissionMap = defaultPermissionsByRole): void {
  if (!hasPermission(role, requiredPermission, permissionMap)) {
    const error = new Error(`Role '${role}' does not have permission '${requiredPermission}'`);
    Object.assign(error, { statusCode: 403, code: "FORBIDDEN" });
    throw error;
  }
}

export function requireTenant(actor: RequestActor, tenantId: string): void {
  if (actor.tenantId !== tenantId) {
    const error = new Error("Actor cannot access this tenant");
    Object.assign(error, { statusCode: 403, code: "TENANT_FORBIDDEN" });
    throw error;
  }
}

export function canViewSecrets(role: string): boolean {
  return ["owner", "admin", "config_manager", "security_admin"].includes(role);
}

export function createActor(input: Partial<RequestActor>, defaults: Partial<RequestActor> = {}): RequestActor {
  return {
    tenantId: input.tenantId ?? defaults.tenantId ?? "demo-tenant",
    userId: input.userId ?? defaults.userId ?? `${input.role ?? defaults.role ?? "viewer"}-user`,
    role: input.role ?? defaults.role ?? "viewer",
    permissions: input.permissions ?? defaults.permissions
  };
}

export function matchesPermission(granted: string, required: string): boolean {
  if (granted === "*" || granted === required) return true;
  if (granted.endsWith(".*")) {
    const prefix = granted.slice(0, -2);
    return required === prefix || required.startsWith(`${prefix}.`);
  }
  if (granted.startsWith("*.")) {
    return required.endsWith(granted.slice(1));
  }
  return false;
}
