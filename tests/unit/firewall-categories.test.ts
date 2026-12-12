// SPDX-License-Identifier: MIT
// Firewall categories (homelab fork): resource unit tests.
import { describe, it, expect, jest } from '@jest/globals';
import { FirewallCategoryResource, normaliseColor } from '../../src/resources/firewall/category.js';

const MGMT = 'af9b1103-c435-435b-82e3-f8912daada0e';
const LAB = '1980d1b4-3c8f-49b3-840f-95a6ca9d6924';
const rows = { rows: [
  { uuid: MGMT, name: 'This Firewall', color: '', auto: '0' },
  { uuid: LAB, name: 'LAB', color: 'ff0000', auto: '0' },
] };

function mock(extra: Record<string, unknown> = {}) {
  const calls: [string, any][] = [];
  const post = jest.fn(async (p: string, b: any) => {
    calls.push([p, b]);
    if (p === '/firewall/category/search_item') return rows;
    const key = Object.keys(extra).find(k => p.startsWith(k));
    return key ? extra[key] : {};
  });
  return { calls, post, get: jest.fn() };
}

describe('normaliseColor', () => {
  it('accepts 6 hex digits with or without #, lowercases, and refuses the rest', () => {
    expect(normaliseColor('#1F6FEB')).toBe('1f6feb');
    expect(normaliseColor('00ff00')).toBe('00ff00');
    expect(normaliseColor('')).toBe('');
    expect(() => normaliseColor('blue')).toThrow(/6 hex digits/);
    expect(() => normaliseColor('#fff')).toThrow(/6 hex digits/);
  });
});

describe('FirewallCategoryResource', () => {
  it('lists categories in plain fields', async () => {
    const r = new FirewallCategoryResource(mock() as any);
    expect(await r.list()).toEqual([
      { uuid: MGMT, name: 'This Firewall', color: '', auto: false },
      { uuid: LAB, name: 'LAB', color: 'ff0000', auto: false },
    ]);
  });

  it('maps names and uuids to comma-joined uuids, deduplicated; [] clears', async () => {
    const r = new FirewallCategoryResource(mock() as any);
    expect(await r.toUuids(['lab', MGMT, 'LAB'])).toBe(`${LAB},${MGMT}`);
    expect(await r.toUuids([])).toBe('');
    await expect(r.toUuids(['Nope'])).rejects.toThrow(/No category "Nope".*create_firewall_category/);
  });

  it('creates with a normalised colour and refuses duplicates or commas', async () => {
    const c = mock({ '/firewall/category/add_item': { result: 'saved', uuid: 'new' } });
    const r = new FirewallCategoryResource(c as any);
    expect(await r.create({ name: 'Lab egress', color: '#2DA44E' })).toMatchObject({ uuid: 'new' });
    expect(c.calls.find(x => x[0] === '/firewall/category/add_item')?.[1]).toEqual({ category: { name: 'Lab egress', color: '2da44e', auto: '0' } });
    await expect(r.create({ name: 'lab' })).rejects.toThrow(/already exists/);
    await expect(r.create({ name: 'a,b' })).rejects.toThrow(/comma/);
  });

  it('updates by name, sending the full item so OPNsense can detect a rename', async () => {
    const c = mock({ '/firewall/category/set_item/': { result: 'saved' } });
    await new FirewallCategoryResource(c as any).update('this firewall', { name: 'Management', color: '1f6feb' });
    expect(c.calls.find(x => x[0].startsWith('/firewall/category/set_item/'))).toEqual(
      [`/firewall/category/set_item/${MGMT}`, { category: { name: 'Management', color: '1f6feb', auto: '0' } }]);
  });

  it('refuses an empty update and surfaces "in use" on delete', async () => {
    const r = new FirewallCategoryResource(mock({ '/firewall/category/del_item/': { result: 'failed' } }) as any);
    await expect(r.update('LAB', {})).rejects.toThrow(/Nothing to change/);
    await expect(r.delete('LAB')).rejects.toThrow(/refused to delete/);
  });

  it('does not report success in dry-run', async () => {
    const r = new FirewallCategoryResource(mock({ '/firewall/category/add_item': { result: 'dry-run', dryRun: true } }) as any);
    expect(await r.create({ name: 'X' })).toMatchObject({ dryRun: true });
  });
});
