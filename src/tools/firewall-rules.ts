// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: Firewall rules, presets and rule order.
// Moved verbatim from src/index.ts (#29): definitions from ListTools, handlers
// from the CallTool switch, with `this` (the server) now `ctx`.
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { strictFlag } from '../utils/flag.js';
import { statusHandler } from './shared.js';
import { InterfaceMapper } from '../utils/interface-mapper.js';
import type { ToolEntry } from './types.js';

/** OPNsense address family: inet (IPv4), inet6 (IPv6) or inet46 (both). */
function ipProtocol(value: unknown): string {
  const v = String(value).trim().toLowerCase();
  if (!['inet', 'inet6', 'inet46'].includes(v)) {
    throw new McpError(ErrorCode.InvalidParams, `ipprotocol must be inet, inet6 or inet46, got "${value}"`);
  }
  return v;
}

/** A list argument: array of strings, or one comma-separated string. */
function stringList(value: unknown, name: string): string[] {
  if (Array.isArray(value)) return value.map(v => String(v).trim()).filter(Boolean);
  if (typeof value === 'string') return value.split(',').map(v => v.trim()).filter(Boolean);
  throw new McpError(ErrorCode.InvalidParams, `${name} must be a list of names or uuids`);
}

/** Rule sequence: an integer 1-999999 (OPNsense FilterSequenceField). */
function sequenceValue(value: unknown): string {
  const n = Number(value);
  if (!Number.isInteger(n) || n < 1 || n > 999999) {
    throw new McpError(ErrorCode.InvalidParams, `sequence must be an integer between 1 and 999999, got "${value}"`);
  }
  return String(n);
}

export const firewallRulesTools: ToolEntry[] = [
  {
    definition: {
      name: 'list_firewall_rules',
      description: 'List all firewall rules',
      inputSchema: {
        type: 'object',
        properties: {}
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();
      const rules: any[] = await ctx.firewallRuleResource!.list();
      const names = await ctx.firewallCategoryResource!.names().catch(() => null);
      if (names) {
        for (const r of rules) {
          r.categoryNames = String(r.category ?? '').split(',').filter(Boolean).map((u: string) => names.get(u) ?? u);
        }
      }
      return {
        content: [{
          type: 'text',
          text: JSON.stringify(rules, null, 2)
        }]
      };
    },
  },
  {
    definition: {
      name: 'get_firewall_rule',
      description: 'Get firewall rule details',
      inputSchema: {
        type: 'object',
        properties: {
          uuid: { type: 'string', description: 'Firewall rule UUID' }
        },
        required: ['uuid']
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();
      if (!args || !args.uuid) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          'uuid parameter is required'
        );
      }
      const rule = await ctx.firewallRuleResource!.get(args.uuid as string);
      if (!rule) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          `Firewall rule ${args.uuid} not found`
        );
      }
      return {
        content: [{
          type: 'text',
          text: JSON.stringify(rule, null, 2)
        }]
      };
    },
  },
  {
    definition: {
      name: 'create_firewall_rule',
      description: 'Create a new firewall rule',
      inputSchema: {
        type: 'object',
        properties: {
          action: { type: 'string', description: 'Rule action (pass/block/reject)', enum: ['pass', 'block', 'reject'] },
          interface: { type: 'string', description: 'Interface name' },
          direction: { type: 'string', description: 'Traffic direction', enum: ['in', 'out'] },
          protocol: { type: 'string', description: 'Protocol (any/tcp/udp/icmp)' },
          source: { type: 'string', description: 'Source address/network or "any"' },
          sourcePort: { type: 'string', description: 'Source port (for TCP/UDP)' },
          sourceNot: { type: 'boolean', description: 'Invert the source match: match anything that is NOT `source`', default: false },
          destination: { type: 'string', description: 'Destination address/network or "any"' },
          destinationNot: { type: 'boolean', description: 'Invert the destination match: match anything that is NOT `destination`. E.g. destination=<alias of all local networks> + destinationNot=true means "to the Internet"', default: false },
          destinationPort: { type: 'string', description: 'Destination port (for TCP/UDP)' },
          description: { type: 'string', description: 'Rule description' },
          enabled: { type: 'boolean', description: 'Enable rule', default: true },
          gateway: { type: 'string', description: 'Policy routing: send matching traffic to this gateway (gateway name, e.g. "MIHOMO", or a gateway group). Omit for the routing table default.' },
          sequence: { type: 'number', description: 'Evaluation position among rules of the same kind (interface/group/floating): lower is evaluated first. Omit to append after the last rule (OPNsense uses highest + 100). Check list_firewall_rule_order first; to place a rule right before an existing one, create it and then use move_firewall_rule.' },
          log: { type: 'boolean', description: 'Log packets matching this rule', default: false },
          quick: { type: 'boolean', description: 'Quick: stop evaluating at the first match (OPNsense default). false = last match wins', default: true },
          ipprotocol: { type: 'string', description: 'Address family', enum: ['inet', 'inet6', 'inet46'], default: 'inet' },
          categories: { type: 'array', items: { type: 'string' }, description: 'Category names or uuids (see list_firewall_categories); they must exist' }
        },
        required: ['action', 'interface', 'direction', 'protocol', 'source', 'destination']
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();

      if (!args || !args.action || !args.interface || !args.direction || 
          !args.protocol || !args.source || !args.destination) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          'action, interface, direction, protocol, source, and destination are required'
        );
      }

      try {
        const result = await ctx.firewallRuleResource!.create({
          // Booleans arrive as "false"/"0" as often as false; truthiness
          // would turn "false" into negation on.
          enabled: args.enabled === undefined ? '1' : strictFlag(args.enabled, 'enabled'),
          action: args.action as string,
          interface: args.interface as string,
          direction: args.direction as string,
          ipprotocol: args.ipprotocol === undefined ? 'inet' : ipProtocol(args.ipprotocol),
          protocol: args.protocol as string,
          source_net: args.source as string,
          source_not: args.sourceNot === undefined ? '0' : strictFlag(args.sourceNot, 'sourceNot'),
          source_port: args.sourcePort as string || '',
          destination_net: args.destination as string,
          destination_not: args.destinationNot === undefined ? '0' : strictFlag(args.destinationNot, 'destinationNot'),
          destination_port: args.destinationPort as string || '',
          description: args.description as string || '',
          gateway: args.gateway === undefined ? '' : String(args.gateway).trim(),
          log: args.log === undefined ? '0' : strictFlag(args.log, 'log'),
          quick: args.quick === undefined ? '1' : strictFlag(args.quick, 'quick'),
          ...(args.sequence === undefined ? {} : { sequence: sequenceValue(args.sequence) }),
          category: args.categories === undefined ? '' : await ctx.firewallCategoryResource!.toUuids(stringList(args.categories, 'categories'))
        });

        return {
          content: [{
            type: 'text',
            text: `Successfully created firewall rule with UUID: ${result.uuid}`
          }]
        };
      } catch (error: any) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          error.message
        );
      }
    },
  },
  {
    definition: {
      name: 'create_firewall_preset',
      description: 'Create a firewall rule from a preset',
      inputSchema: {
        type: 'object',
        properties: {
          preset: { 
            type: 'string', 
            description: 'Preset name', 
            enum: ['allow-web', 'allow-ssh', 'block-all'] 
          },
          interface: { type: 'string', description: 'Interface name' },
          source: { type: 'string', description: 'Source override (optional)' },
          destination: { type: 'string', description: 'Destination override (optional)' },
          description: { type: 'string', description: 'Description override (optional)' }
        },
        required: ['preset', 'interface']
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();

      if (!args || !args.preset || !args.interface) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          'preset and interface parameters are required'
        );
      }

      try {
        const presetRule = ctx.firewallRuleResource!.createPreset(
          args.preset as string,
          {
            source: args.source,
            destination: args.destination,
            description: args.description
          }
        );

        const result = await ctx.firewallRuleResource!.create({
          ...presetRule,
          interface: args.interface as string
        } as any);

        return {
          content: [{
            type: 'text',
            text: `Successfully created ${args.preset} firewall rule with UUID: ${result.uuid}`
          }]
        };
      } catch (error: any) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          error.message
        );
      }
    },
  },
  {
    definition: {
      name: 'update_firewall_rule',
      description: 'Update a firewall rule',
      inputSchema: {
        type: 'object',
        properties: {
          uuid: { type: 'string', description: 'Firewall rule UUID' },
          enabled: { type: 'boolean', description: 'Enable/disable rule' },
          description: { type: 'string', description: 'New description' },
          source: { type: 'string', description: 'New source' },
          destination: { type: 'string', description: 'New destination' },
          sourceNot: { type: 'boolean', description: 'Invert the source match (NOT source)' },
          destinationNot: { type: 'boolean', description: 'Invert the destination match (NOT destination)' },
          sourcePort: { type: 'string', description: 'New source port' },
          destinationPort: { type: 'string', description: 'New destination port' },
          log: { type: 'boolean', description: 'Enable/disable logging for packets matching this rule' },
          action: { type: 'string', description: 'New action', enum: ['pass', 'block', 'reject'] },
          direction: { type: 'string', description: 'New direction', enum: ['in', 'out'] },
          protocol: { type: 'string', description: 'New protocol (any/tcp/udp/icmp/...)' },
          ipprotocol: { type: 'string', description: 'New address family', enum: ['inet', 'inet6', 'inet46'] },
          gateway: { type: 'string', description: 'Policy-routing gateway name or group; empty string removes it (routing table default)' },
          sequence: { type: 'number', description: 'New evaluation position (lower first, among rules of the same kind). Prefer move_firewall_rule to place a rule before another one.' },
          quick: { type: 'boolean', description: 'Quick: stop at first match' },
          categories: { type: 'array', items: { type: 'string' }, description: 'Replace the categories with these names or uuids; [] removes all' }
        },
        required: ['uuid']
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();

      if (!args || !args.uuid) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          'uuid parameter is required'
        );
      }

      try {
        const updates: any = {};

        if (args.enabled !== undefined) {
          updates.enabled = strictFlag(args.enabled, 'enabled');
        }
        if (args.description !== undefined) {
          updates.description = args.description;
        }
        if (args.source !== undefined) {
          updates.source_net = args.source;
        }
        if (args.destination !== undefined) {
          updates.destination_net = args.destination;
        }
        if (args.sourceNot !== undefined) {
          updates.source_not = strictFlag(args.sourceNot, 'sourceNot');
        }
        if (args.destinationNot !== undefined) {
          updates.destination_not = strictFlag(args.destinationNot, 'destinationNot');
        }
        if (args.sourcePort !== undefined) {
          updates.source_port = args.sourcePort;
        }
        if (args.destinationPort !== undefined) {
          updates.destination_port = args.destinationPort;
        }
        if (args.log !== undefined) {
          updates.log = strictFlag(args.log, 'log');
        }
        if (args.action !== undefined) {
          updates.action = String(args.action);
        }
        if (args.direction !== undefined) {
          updates.direction = String(args.direction);
        }
        if (args.protocol !== undefined) {
          updates.protocol = InterfaceMapper.mapProtocol(String(args.protocol));
        }
        if (args.ipprotocol !== undefined) {
          updates.ipprotocol = ipProtocol(args.ipprotocol);
        }
        if (args.gateway !== undefined) {
          updates.gateway = String(args.gateway).trim();
        }
        if (args.sequence !== undefined) {
          updates.sequence = sequenceValue(args.sequence);
        }
        if (args.quick !== undefined) {
          updates.quick = strictFlag(args.quick, 'quick');
        }
        if (args.categories !== undefined) {
          updates.categories = await ctx.firewallCategoryResource!.toUuids(stringList(args.categories, 'categories'));
        }

        await ctx.firewallRuleResource!.update(args.uuid as string, updates);

        return {
          content: [{
            type: 'text',
            text: `Successfully updated firewall rule ${args.uuid}`
          }]
        };
      } catch (error: any) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          error.message
        );
      }
    },
  },
  {
    definition: {
      name: 'move_firewall_rule',
      description: 'Move a rule so it is evaluated right before another rule (both must be the same kind: interface, group or floating), then apply. OPNsense renumbers sequences itself. Use list_firewall_rule_order to find the uuids and to check the result.',
      inputSchema: {
        type: 'object',
        properties: {
          uuid: { type: 'string', description: 'UUID of the rule to move' },
          beforeUuid: { type: 'string', description: 'UUID of the rule it should come right before' }
        },
        required: ['uuid', 'beforeUuid']
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();
      if (!args || !args.uuid || !args.beforeUuid) {
        throw new McpError(ErrorCode.InvalidRequest, 'uuid and beforeUuid are required');
      }
      try {
        await ctx.firewallRuleResource!.moveBefore(String(args.uuid), String(args.beforeUuid));
        return {
          content: [{
            type: 'text',
            text: `Moved firewall rule ${args.uuid} before ${args.beforeUuid}`
          }]
        };
      } catch (error: any) {
        throw new McpError(ErrorCode.InvalidRequest, error.message);
      }
    },
  },
  {
    definition: {
      name: 'delete_firewall_rule',
      description: 'Delete a firewall rule',
      inputSchema: {
        type: 'object',
        properties: {
          uuid: { type: 'string', description: 'Firewall rule UUID' }
        },
        required: ['uuid']
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();

      if (!args || !args.uuid) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          'uuid parameter is required'
        );
      }

      try {
        await ctx.firewallRuleResource!.delete(args.uuid as string);
        return {
          content: [{
            type: 'text',
            text: `Successfully deleted firewall rule ${args.uuid}`
          }]
        };
      } catch (error: any) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          error.message
        );
      }
    },
  },
  {
    definition: {
      name: 'toggle_firewall_rule',
      description: 'Toggle firewall rule enabled/disabled',
      inputSchema: {
        type: 'object',
        properties: {
          uuid: { type: 'string', description: 'Firewall rule UUID' }
        },
        required: ['uuid']
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();

      if (!args || !args.uuid) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          'uuid parameter is required'
        );
      }

      try {
        await ctx.firewallRuleResource!.toggle(args.uuid as string);
        return {
          content: [{
            type: 'text',
            text: `Successfully toggled firewall rule ${args.uuid}`
          }]
        };
      } catch (error: any) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          error.message
        );
      }
    },
  },
  {
    definition: {
      name: 'toggle_firewall_rule_log',
      description: 'Toggle logging on/off for a firewall rule, or set it explicitly with the "enable" argument',
      inputSchema: {
        type: 'object',
        properties: {
          uuid: { type: 'string', description: 'Firewall rule UUID' },
          enable: { type: 'boolean', description: 'Optional: set logging explicitly (true=on, false=off). If omitted, the current state is flipped.' }
        },
        required: ['uuid']
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();

      if (!args || !args.uuid) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          'uuid parameter is required'
        );
      }

      try {
        if (args.enable !== undefined) {
          args.enable = strictFlag(args.enable, 'enable') === '1';
          await ctx.firewallRuleResource!.setLog(args.uuid as string, args.enable as boolean);
          return {
            content: [{
              type: 'text',
              text: `Successfully set logging ${args.enable ? 'on' : 'off'} for firewall rule ${args.uuid}`
            }]
          };
        }
        await ctx.firewallRuleResource!.toggleLog(args.uuid as string);
        return {
          content: [{
            type: 'text',
            text: `Successfully toggled logging for firewall rule ${args.uuid}`
          }]
        };
      } catch (error: any) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          error.message
        );
      }
    },
  },
  {
    definition: {
      name: 'find_firewall_rules',
      description: 'Find firewall rules by description',
      inputSchema: {
        type: 'object',
        properties: {
          description: { type: 'string', description: 'Description to search for' }
        },
        required: ['description']
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();

      if (!args || !args.description) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          'description parameter is required'
        );
      }

      try {
        const rules = await ctx.firewallRuleResource!.findByDescription(args.description as string);
        return {
          content: [{
            type: 'text',
            text: JSON.stringify(rules, null, 2)
          }]
        };
      } catch (error: any) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          error.message
        );
      }
    },
  },
  {
    definition: {
      name: 'list_firewall_rule_order',
      description: 'Filter rules in the order OPNsense evaluates them, with tier (automatic, floating, group, interface), sequence and pf packet counters. The tier outranks the sequence number, so a rule on an interface group beats a rule on a member interface. Use unusedOnly to find enabled rules with no hits since the ruleset was last loaded.',
      inputSchema: {
        type: 'object',
        properties: {
          interface: { type: 'string', description: 'Only rules that can apply to this interface (its own, floating and group rules)' },
          unusedOnly: { type: 'boolean', description: 'Only enabled rules with 0 packets' },
          includeAutomatic: { type: 'boolean', description: 'Include automatic/system rules (default false)' }
        }
      }
    },
    handler: statusHandler,
  },
];
