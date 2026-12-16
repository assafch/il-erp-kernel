// Base manifest (operations.ts) + route modules (route-modules.ts), merged and checked once per server instance.
// OPERATIONS, ROUTES and MCP_TOOL_NAMES stay base-only so the Layer 5 contract tests keep pinning the Layer 5 set.
import { mcpToolViolations } from './mcp-blocklist.js';
import { type Operation, OPERATIONS } from './operations.js';
import type { RouteModule } from './route-kit.js';

/** Every operation of the base manifest and of `modules`. Throws on a duplicate operation name. */
export function allOperations(modules: readonly RouteModule[]): Operation[] {
  const out = [...(Object.values(OPERATIONS) as Operation[])];
  const seen = new Map(out.map((o) => [o.name, 'layer5']));
  for (const m of modules) {
    for (const [key, op] of Object.entries(m.operations)) {
      if (key !== op.name) throw new Error(`route module ${m.name}: operations key ${key} must equal op.name ${op.name}`);
      const prev = seen.get(op.name);
      if (prev) throw new Error(`route module ${m.name}: operation ${op.name} is already defined by ${prev}`);
      seen.set(op.name, m.name);
      out.push(op);
    }
    for (const r of m.routes) {
      if (m.operations[r.op.name] !== r.op) {
        throw new Error(`route module ${m.name}: route ${r.method} ${r.pattern} serves ${r.op.name}, which is not one of its operations`);
      }
    }
  }
  return out;
}

/**
 * The MCP tool set: base tools exactly as before (MCP_TOOL_NAMES), plus module operations with `mcp: true`.
 * A module operation that asks for MCP but is consoleOnly / GATEWAY-scoped / blocklisted is a configuration error.
 */
export function mcpToolOperations(modules: readonly RouteModule[]): Operation[] {
  const ops = allOperations(modules).filter((o) => o.mcp && o.roleKind !== 'GATEWAY');
  const bad = ops.flatMap(mcpToolViolations);
  if (bad.length) throw new Error(`MCP tool set refused:\n  ${bad.join('\n  ')}`);
  return ops;
}
