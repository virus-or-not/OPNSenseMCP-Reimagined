// SPDX-License-Identifier: MIT
// Firewall categories: labels that group rules (and NAT entries, aliases)
// in the GUI. Assign them to rules with create/update_firewall_rule
// `categories`.
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import type { ToolEntry, ToolHandler } from './types.js';

const handler: ToolHandler = async (ctx, args, name) => {
  await ctx.ensureInitialized();
  const a: any = args ?? {};
  const cats = ctx.firewallCategoryResource!;
  const req = (k: string) => {
    if (a[k] === undefined || a[k] === '') throw new McpError(ErrorCode.InvalidRequest, `${k} is required`);
    return a[k];
  };
  const handlers: Record<string, () => Promise<unknown>> = {
    list_firewall_categories: () => cats.list(),
    create_firewall_category: () => cats.create({ name: req('name'), color: a.color, auto: a.auto }),
    update_firewall_category: () => cats.update(req('category'), { name: a.name, color: a.color, auto: a.auto }),
    delete_firewall_category: () => cats.delete(req('category')),
  };
  try {
    const result: any = await handlers[name]();
    const text = result && typeof result === 'object' && result.dryRun === true
      ? ctx.writeDone(`${name} ${JSON.stringify(a)}`)
      : JSON.stringify(result, null, 2);
    return { content: [{ type: 'text', text }] };
  } catch (error: any) {
    if (error instanceof McpError) throw error;
    throw new McpError(ErrorCode.InvalidRequest, `${name} failed: ${error.message}`);
  }
};

export const firewallCategoriesTools: ToolEntry[] = [
  {
    definition: {
      name: 'list_firewall_categories',
      description: 'Firewall categories (name, color, uuid). Rules show their categories by uuid; list_firewall_rules also adds the names.',
      inputSchema: { type: 'object', properties: {} },
    },
    handler,
  },
  {
    definition: {
      name: 'create_firewall_category',
      description: 'Create a firewall category (a label for grouping rules in the GUI; changes nothing in pf). Then assign it with create_firewall_rule / update_firewall_rule `categories`.',
      inputSchema: {
        type: 'object',
        properties: {
          name: { type: 'string', description: 'Category name (unique, no comma)' },
          color: { type: 'string', description: 'Colour as 6 hex digits, with or without # (e.g. 1f6feb)' },
          auto: { type: 'boolean', description: 'Mark as automatically created (normally false)' },
        },
        required: ['name'],
      },
    },
    handler,
  },
  {
    definition: {
      name: 'update_firewall_category',
      description: 'Rename or recolour a firewall category. A rename is applied by OPNsense everywhere the category is used.',
      inputSchema: {
        type: 'object',
        properties: {
          category: { type: 'string', description: 'Category name or uuid' },
          name: { type: 'string', description: 'New name (no comma)' },
          color: { type: 'string', description: 'New colour, 6 hex digits; "" removes it' },
          auto: { type: 'boolean', description: 'Automatically created flag' },
        },
        required: ['category'],
      },
    },
    handler,
  },
  {
    definition: {
      name: 'delete_firewall_category',
      description: 'Delete a firewall category. OPNsense refuses while any rule, NAT entry or alias still uses it: remove it from those first (update_firewall_rule categories).',
      inputSchema: {
        type: 'object',
        properties: { category: { type: 'string', description: 'Category name or uuid' } },
        required: ['category'],
      },
    },
    handler,
  },
];
