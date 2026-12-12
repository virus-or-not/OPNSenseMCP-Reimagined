// SPDX-License-Identifier: MIT
// Policy routing, rule ordering and gateway creation (homelab fork).
//
// End to end: the real server over stdio against a stand-in API on
// 127.0.0.1, checking the bodies and paths it would send to OPNsense.
// OPNSENSE_HOST is given WITH a trailing slash on purpose: the client must
// not turn it into "//api/..." (403 from the ACL on a real firewall).
import { describe, it, expect, beforeAll, afterAll, beforeEach, jest } from '@jest/globals';
import http from 'http';
import { AddressInfo } from 'net';
import path from 'path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { GatewayResource } from '../../src/resources/routing/gateways.js';
import { OPNSenseAPIError } from '../../src/api/client.js';

const UUID = '0b6c1a52-1f0e-4c38-9a1d-6f1e2d3c4b5a';
const OTHER = '9d8c7b6a-5f4e-4d3c-8b2a-1f0e9d8c7b6a';
const GW_UUID = '6c6bb70e-0180-4426-9b9a-3d00ce4b6839';
const CAT_A = 'aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa';
const CAT_B = 'bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb';

let api: http.Server;
let client: Client;
let bodies: Record<string, any> = {};
let urls: string[] = [];

function answer(url: string): unknown {
  if (url === '/api/core/firmware/info') return { product_version: '26.7.3' };
  if (url.endsWith('/firewall/filter/addRule')) return { result: 'saved', uuid: UUID };
  if (url.includes('/firewall/filter/setRule/')) return { result: 'saved' };
  if (url.includes(`/firewall/filter/getRule/${UUID}`)) return { rule: { enabled: '1', log: '0', description: 'x' } };
  if (url.includes('/firewall/filter/move_rule_before/')) return { status: 'ok' };
  if (url.endsWith('/firewall/filter/apply')) return { status: 'ok' };
  if (url.endsWith('/routing/settings/search_gateway')) {
    return { rows: [{ uuid: GW_UUID, name: 'WAN_GW', interface: 'wan', gateway: '192.168.2.1', ipprotocol: 'inet' }] };
  }
  if (url.endsWith('/routing/settings/add_gateway')) return { result: 'saved', uuid: OTHER };
  if (url.includes('/routing/settings/del_gateway/')) return { result: 'deleted' };
  if (url.endsWith('/routing/settings/reconfigure')) return { status: 'ok' };
  if (url.endsWith('/firewall/category/add_item')) return { result: 'saved', uuid: 'cccccccc-3333-4333-8333-cccccccccccc' };
  if (url.endsWith('/firewall/category/search_item')) {
    return { rows: [{ uuid: CAT_A, name: 'Lab egress', color: '', auto: '0' }, { uuid: CAT_B, name: 'Lab isolation', color: '', auto: '0' }] };
  }
  return {};
}

beforeAll(async () => {
  api = http.createServer((req, res) => {
    let data = '';
    req.on('data', c => { data += c; });
    req.on('end', () => {
      urls.push(req.url ?? '');
      const key = (req.url ?? '').replace(/(\/[0-9a-f-]{36})+$/, '');
      if (req.method === 'POST' && data) bodies[key] = JSON.parse(data);
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify(answer(req.url ?? '')));
    });
  });
  await new Promise<void>(r => api.listen(0, '127.0.0.1', r));
  const repo = process.cwd();
  const env = Object.fromEntries(Object.entries(process.env).filter(([k, v]) => !k.startsWith('OPNSENSE') && v !== undefined)) as Record<string, string>;
  const transport = new StdioClientTransport({
    command: path.join(repo, 'node_modules/.bin/tsx'), args: [path.join(repo, 'src/index.ts')],
    cwd: repo, stderr: 'ignore',
    env: {
      ...env,
      OPNSENSE_HOST: `http://127.0.0.1:${(api.address() as AddressInfo).port}/`,
      OPNSENSE_API_KEY: 'k', OPNSENSE_API_SECRET: 's', BACKUP_ENABLED: 'false', IAC_ENABLED: 'false',
    },
  });
  client = new Client({ name: 'rules-gateways-test', version: '0' });
  await client.connect(transport);
}, 60000);

afterAll(async () => {
  await client?.close();
  api?.close();
});

beforeEach(() => { bodies = {}; urls = []; });

async function call(name: string, args: Record<string, unknown>): Promise<string> {
  try {
    const r = await client.callTool({ name, arguments: args }) as { content: Array<{ text: string }> };
    return r.content[0].text;
  } catch (e) {
    return (e as Error).message;
  }
}

const base = { action: 'pass', interface: 'lan', direction: 'in', protocol: 'any', source: 'LabEgressVPN', destination: 'InternalNets', destinationNot: true };

describe('trailing slash in OPNSENSE_HOST', () => {
  it('never sends a doubled slash', async () => {
    await call('create_firewall_rule', base);
    expect(urls.length).toBeGreaterThan(0);
    expect(urls.every(u => u.startsWith('/api/') && !u.includes('//'))).toBe(true);
  }, 30000);
});

describe('create_firewall_rule: policy routing and position', () => {
  it('sends gateway, sequence, log, quick and ipprotocol', async () => {
    await call('create_firewall_rule', { ...base, gateway: 'MIHOMO', sequence: 605, log: true, quick: true, ipprotocol: 'inet' });
    expect(bodies['/api/firewall/filter/addRule'].rule).toMatchObject({
      gateway: 'MIHOMO', sequence: '605', log: '1', quick: '1', ipprotocol: 'inet', destination_not: '1',
    });
  }, 30000);

  it('omits sequence when not given (OPNsense appends) and keeps the defaults', async () => {
    await call('create_firewall_rule', base);
    const rule = bodies['/api/firewall/filter/addRule'].rule;
    expect(rule).not.toHaveProperty('sequence');
    expect(rule).toMatchObject({ gateway: '', log: '0', quick: '1', ipprotocol: 'inet' });
  }, 30000);

  it('rejects a bad sequence or address family and sends nothing', async () => {
    expect(await call('create_firewall_rule', { ...base, sequence: 0 })).toMatch(/sequence must be an integer between 1 and 999999/);
    expect(await call('create_firewall_rule', { ...base, sequence: 12.5 })).toMatch(/sequence must be an integer/);
    expect(await call('create_firewall_rule', { ...base, ipprotocol: 'ipv4' })).toMatch(/ipprotocol must be inet, inet6 or inet46/);
    expect(bodies['/api/firewall/filter/addRule']).toBeUndefined();
  }, 30000);
});

describe('update_firewall_rule: new fields', () => {
  it('sends only the changed fields, gateway and sequence included', async () => {
    await call('update_firewall_rule', { uuid: UUID, gateway: 'MIHOMO', sequence: 605, quick: 'false', action: 'block', ipprotocol: 'inet46' });
    expect(bodies['/api/firewall/filter/setRule'].rule).toEqual({ gateway: 'MIHOMO', sequence: '605', quick: '0', action: 'block', ipprotocol: 'inet46' });
  }, 30000);

  it('an empty gateway removes policy routing', async () => {
    await call('update_firewall_rule', { uuid: UUID, gateway: '' });
    expect(bodies['/api/firewall/filter/setRule'].rule).toEqual({ gateway: '' });
  }, 30000);
});

describe('categories on rules', () => {
  it('create_firewall_rule sends categories (by name) as uuids in `categories`', async () => {
    await call('create_firewall_rule', { ...base, categories: ['lab egress', CAT_B] });
    const rule = bodies['/api/firewall/filter/addRule'].rule;
    expect(rule.categories).toBe(`${CAT_A},${CAT_B}`);
    expect(rule).not.toHaveProperty('category');
  }, 30000);

  it('update_firewall_rule replaces categories; [] clears them', async () => {
    await call('update_firewall_rule', { uuid: UUID, categories: ['Lab isolation'] });
    expect(bodies['/api/firewall/filter/setRule'].rule).toEqual({ categories: CAT_B });
    await call('update_firewall_rule', { uuid: UUID, categories: [] });
    expect(bodies['/api/firewall/filter/setRule'].rule).toEqual({ categories: '' });
  }, 30000);

  it('refuses an unknown category and sends nothing', async () => {
    expect(await call('create_firewall_rule', { ...base, categories: ['Nope'] })).toMatch(/No category "Nope"/);
    expect(bodies['/api/firewall/filter/addRule']).toBeUndefined();
  }, 30000);

  it('category tools: create posts add_item', async () => {
    await call('create_firewall_category', { name: 'Management', color: '#1F6FEB' });
    expect(bodies['/api/firewall/category/add_item']).toEqual({ category: { name: 'Management', color: '1f6feb', auto: '0' } });
  }, 30000);
});

describe('move_firewall_rule', () => {
  it('posts move_rule_before/<uuid>/<before> and applies', async () => {
    const text = await call('move_firewall_rule', { uuid: UUID, beforeUuid: OTHER });
    expect(text).toMatch(/Moved firewall rule/);
    expect(urls).toContain(`/api/firewall/filter/move_rule_before/${UUID}/${OTHER}`);
    expect(urls).toContain('/api/firewall/filter/apply');
  }, 30000);

  it('refuses moving a rule before itself or a non-uuid', async () => {
    expect(await call('move_firewall_rule', { uuid: UUID, beforeUuid: UUID })).toMatch(/before itself/);
    expect(await call('move_firewall_rule', { uuid: 'lan', beforeUuid: UUID })).toMatch(/uuid|UUID/);
    expect(urls.some(u => u.includes('move_rule_before'))).toBe(false);
  }, 30000);
});

describe('create_gateway / delete_gateway (tools)', () => {
  it('creates with monitoring as given and never as default unless asked', async () => {
    await call('create_gateway', { name: 'MIHOMO', interface: 'WAN', address: '192.168.2.4', monitorDisable: true, description: 'mihomo egress' });
    expect(bodies['/api/routing/settings/add_gateway'].gateway_item).toEqual({
      name: 'MIHOMO', interface: 'wan', ipprotocol: 'inet', gateway: '192.168.2.4', descr: 'mihomo egress',
      disabled: '0', defaultgw: '0', fargw: '0', monitor_disable: '1',
    });
    expect(urls.at(-1)).toBe('/api/routing/settings/reconfigure');
  }, 30000);

  it('refuses a duplicate name and a bad name', async () => {
    expect(await call('create_gateway', { name: 'wan_gw', interface: 'wan', address: '192.0.2.9' })).toMatch(/already exists/);
    expect(await call('create_gateway', { name: 'BAD-NAME', interface: 'wan', address: '192.0.2.9' })).toMatch(/letters, digits and underscore/);
    expect(bodies['/api/routing/settings/add_gateway']).toBeUndefined();
  }, 30000);

  it('deletes by name and applies', async () => {
    await call('delete_gateway', { gateway: 'WAN_GW' });
    expect(urls).toContain(`/api/routing/settings/del_gateway/${GW_UUID}`);
    expect(urls.at(-1)).toBe('/api/routing/settings/reconfigure');
  }, 30000);
});

describe('GatewayResource: gateway group endpoint fallback (26.7.3 ACL)', () => {
  function client403(okBase: string) {
    const calls: string[] = [];
    return {
      calls,
      get: jest.fn(async () => ({})),
      post: jest.fn(async (p: string) => {
        calls.push(p);
        if (!p.startsWith(okBase)) throw new OPNSenseAPIError('Forbidden', 403);
        return p.endsWith('/search') ? { rows: [{ uuid: GW_UUID, name: 'G', item: 'A' }] } : { result: 'saved', uuid: 'x' };
      }),
    };
  }

  it('falls back to routing/groupsettings on 403 and remembers it', async () => {
    const c = client403('/routing/groupsettings/');
    const r = new GatewayResource(c as any);
    expect((await r.listGroups()).map(g => g.name)).toEqual(['G']);
    await r.listGroups();
    expect(c.calls).toEqual([
      '/routing/group_settings/search', '/routing/groupsettings/search', '/routing/groupsettings/search',
    ]);
  });

  it('uses routing/group_settings when that one is allowed', async () => {
    const c = client403('/routing/group_settings/');
    await new GatewayResource(c as any).listGroups();
    expect(c.calls).toEqual(['/routing/group_settings/search']);
  });

  it('explains a 403 when neither spelling is allowed (26.7.3 ACL bug)', async () => {
    const c = {
      get: jest.fn(),
      post: jest.fn(async (p: string) => {
        throw p.startsWith('/routing/group_settings/') ? new OPNSenseAPIError('Forbidden', 403) : new OPNSenseAPIError('Endpoint not found', 404);
      }),
    };
    await expect(new GatewayResource(c as any).listGroups()).rejects.toThrow(/System: Gateway Groups.*26\.7/);
  });

  it('does not hide other errors behind the fallback', async () => {
    const c = { get: jest.fn(), post: jest.fn(async () => { throw new OPNSenseAPIError('Internal', 500); }) };
    await expect(new GatewayResource(c as any).listGroups()).rejects.toThrow(/Internal/);
    expect(c.post).toHaveBeenCalledTimes(1);
  });
});
