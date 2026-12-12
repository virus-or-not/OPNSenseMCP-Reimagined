// SPDX-License-Identifier: MIT
// Firewall categories (Firewall: Categories) via the MVC category API
// (firewall/category/*). Categories are labels for rules, NAT entries and
// aliases: they change nothing in pf, so no filter apply is needed.
import { OPNSenseAPIClient } from '../../api/client.js';

export interface FirewallCategory {
  uuid: string;
  name: string;
  color: string;   // 6 hex digits, no '#', or '' for none
  auto: boolean;   // created automatically (e.g. by a plugin)
}

export interface CategoryInput {
  name?: string;
  color?: string;
  auto?: boolean;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const bool = (v: unknown) => ['1', 'true', 'yes'].includes(String(v).toLowerCase());

/** '#1F6FEB', '1f6feb' -> '1f6feb'; '' -> '' (no colour). */
export function normaliseColor(color: string): string {
  const c = String(color).trim().replace(/^#/, '');
  if (c === '') return '';
  if (!/^[0-9a-fA-F]{6}$/.test(c)) throw new Error(`color must be 6 hex digits (e.g. 1f6feb or #1f6feb), got "${color}"`);
  return c.toLowerCase();
}

export class FirewallCategoryResource {
  constructor(private client: OPNSenseAPIClient) {}

  async list(): Promise<FirewallCategory[]> {
    const res: any = await this.client.post('/firewall/category/search_item', { current: 1, rowCount: -1 });
    return (res?.rows ?? []).map((r: any) => ({
      uuid: String(r.uuid ?? ''),
      name: String(r.name ?? ''),
      color: String(r.color ?? ''),
      auto: bool(r.auto),
    }));
  }

  /** Category by uuid or exact name (case-insensitive). */
  async resolve(id: string): Promise<FirewallCategory> {
    const all = await this.list();
    const hit = all.find(c => c.uuid === id) ?? all.find(c => c.name.toLowerCase() === String(id).toLowerCase());
    if (!hit) throw new Error(`No category "${id}". Categories: ${all.map(c => c.name).join(', ') || '(none)'}`);
    return hit;
  }

  /**
   * Names or uuids -> comma-joined uuids, as a rule's `categories` field
   * expects. An empty list clears the categories.
   */
  async toUuids(ids: string[]): Promise<string> {
    if (!ids.length) return '';
    const all = await this.list();
    const out: string[] = [];
    for (const id of ids) {
      const hit = all.find(c => c.uuid === id) ?? all.find(c => c.name.toLowerCase() === String(id).toLowerCase());
      if (!hit) throw new Error(`No category "${id}". Create it first (create_firewall_category). Categories: ${all.map(c => c.name).join(', ') || '(none)'}`);
      if (!out.includes(hit.uuid)) out.push(hit.uuid);
    }
    return out.join(',');
  }

  /** uuid -> name map, for showing rules with readable categories. */
  async names(): Promise<Map<string, string>> {
    return new Map((await this.list()).map(c => [c.uuid, c.name]));
  }

  async create(input: CategoryInput): Promise<{ dryRun: boolean; uuid?: string; category: Record<string, string> }> {
    const name = String(input.name ?? '').trim();
    if (!name) throw new Error('name is required');
    if (name.includes(',')) throw new Error('A category name cannot contain a comma.');
    if ((await this.list()).some(c => c.name.toLowerCase() === name.toLowerCase())) {
      throw new Error(`A category named "${name}" already exists; use update_firewall_category.`);
    }
    const category: Record<string, string> = {
      name,
      color: input.color === undefined ? '' : normaliseColor(input.color),
      auto: input.auto ? '1' : '0',
    };
    const res: any = await this.client.post('/firewall/category/add_item', { category });
    if (res?.dryRun) return { dryRun: true, category };
    if (res?.result !== 'saved') throw new Error(`OPNsense refused the category: ${JSON.stringify(res?.validations ?? res)}`);
    return { dryRun: false, uuid: res?.uuid, category };
  }

  /**
   * Rename / recolour. OPNsense renames the category everywhere it is used
   * (rules, NAT, aliases) as part of set_item.
   */
  async update(id: string, input: CategoryInput): Promise<{ dryRun: boolean; uuid: string; changes: Record<string, string> }> {
    const cat = await this.resolve(id);
    const changes: Record<string, string> = {};
    if (input.name !== undefined) {
      const name = String(input.name).trim();
      if (!name || name.includes(',')) throw new Error('name must be non-empty and contain no comma');
      changes.name = name;
    }
    if (input.color !== undefined) changes.color = normaliseColor(input.color);
    if (input.auto !== undefined) changes.auto = input.auto ? '1' : '0';
    if (!Object.keys(changes).length) throw new Error('Nothing to change: give name, color or auto.');
    // set_item needs the name in the body to detect a rename; send the full item.
    const category = { name: cat.name, color: cat.color, auto: cat.auto ? '1' : '0', ...changes };
    const res: any = await this.client.post(`/firewall/category/set_item/${cat.uuid}`, { category });
    if (res?.dryRun) return { dryRun: true, uuid: cat.uuid, changes };
    if (res?.result !== 'saved') throw new Error(`OPNsense refused the change: ${JSON.stringify(res?.validations ?? res)}`);
    return { dryRun: false, uuid: cat.uuid, changes };
  }

  /** OPNsense refuses to delete a category that is still in use. */
  async delete(id: string): Promise<{ dryRun: boolean; uuid: string; name: string }> {
    const cat = await this.resolve(id);
    if (!UUID_RE.test(cat.uuid)) throw new Error(`Category "${cat.name}" has no configurable uuid.`);
    const res: any = await this.client.post(`/firewall/category/del_item/${cat.uuid}`, {});
    if (res?.dryRun) return { dryRun: true, uuid: cat.uuid, name: cat.name };
    if (res?.result !== 'deleted') throw new Error(`OPNsense refused to delete the category: ${JSON.stringify(res)}`);
    return { dryRun: false, uuid: cat.uuid, name: cat.name };
  }
}
