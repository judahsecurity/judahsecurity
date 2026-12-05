type DomainInventoryUser = {
  organization_id?: number | null;
  is_superuser?: boolean;
  role: string;
};

export function domainInventoryContext(user: DomainInventoryUser | null, selectedOrgId?: number) {
  const candidate = user?.is_superuser ? selectedOrgId ?? user.organization_id : user?.organization_id;
  const organizationId = typeof candidate === 'number' && Number.isSafeInteger(candidate) && candidate > 0
    ? candidate : undefined;
  const canWrite = Boolean(organizationId && (user?.is_superuser || user?.role === 'admin' || user?.role === 'analyst'));
  return { organizationId, canWrite };
}

export function prepareDomainInventoryCsv(input: string) {
  const names = new Set(input.trim().toLowerCase().split(/[\s,]+/).filter(Boolean).map((name) => name.replace(/\.$/, '')));
  const invalid: string[] = [];
  const rows: string[] = [];
  for (const name of names) {
    const labels = name.split('.');
    if (name.length > 253 || labels.length < 2 || !/[a-z]/.test(labels[labels.length - 1])
      || labels.some((label) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
      invalid.push(name);
      continue;
    }
    // Preserve Inventory's distinction between domains and subdomains.
    rows.push(`${name},${labels.length > 2 ? 'SUBDOMAIN' : 'DOMAIN'},false,false`);
  }
  return {
    invalid,
    csv: rows.length && !invalid.length ? ['value,asset_type,in_scope,is_monitored', ...rows, ''].join('\n') : '',
  };
}
