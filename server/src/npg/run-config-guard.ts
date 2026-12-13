// NPG local security patch (D-45 option A). Not part of upstream Paperclip.
//
// Issue-level run configuration (assigneeAdapterOverrides and the issue's
// execution environment) is merged over the assignee agent's adapter config at
// run time. An agent able to write it can redirect another agent's run: a new
// cwd, instructions file, command, environment or execution environment
// (NPG security review G3-01, G3-02, G3-03). These helpers let the routes refuse
// such writes from agent actors and let the run path ignore stored overrides.

/** Instance flag that re-enables stored issue adapter overrides at run time. */
export const NPG_ALLOW_ISSUE_ADAPTER_OVERRIDES_ENV = "PAPERCLIP_NPG_ALLOW_ISSUE_ADAPTER_OVERRIDES";

/** Keys that are never honoured from an issue override, even with the flag on. */
export const NPG_SENSITIVE_OVERRIDE_KEYS: readonly string[] = [
  "cwd",
  "instructionsFilePath",
  "instructionsBundleMode",
  "instructionsRootPath",
  "instructionsEntryFile",
  "command",
  "hermesCommand",
  "args",
  "extraArgs",
  "env",
  "dangerouslySkipPermissions",
  "dangerouslyBypassApprovalsAndSandbox",
  "model",
  "maxTurnsPerRun",
  "timeoutSec",
  "graceSec",
  "workspaceStrategy",
  "workspaceRuntime",
  "environmentId",
  "defaultEnvironmentId",
  "homeMode",
];

const NPG_SENSITIVE_OVERRIDE_PREFIXES: readonly string[] = ["filesystem", "network", "sandbox"];

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isNpgSensitiveOverrideKey(key: string): boolean {
  if (NPG_SENSITIVE_OVERRIDE_KEYS.includes(key)) return true;
  const lower = key.toLowerCase();
  return NPG_SENSITIVE_OVERRIDE_PREFIXES.some((prefix) => lower.startsWith(prefix));
}

export function npgIssueAdapterOverridesAllowed(env: NodeJS.ProcessEnv = process.env): boolean {
  return env[NPG_ALLOW_ISSUE_ADAPTER_OVERRIDES_ENV] === "true";
}

/**
 * Run-time filter for a stored override adapterConfig. Default: ignore it
 * entirely. With the instance flag set to "true": keep only non-sensitive keys.
 */
export function npgFilterIssueOverrideAdapterConfig(
  adapterConfig: Record<string, unknown>,
  env: NodeJS.ProcessEnv = process.env,
): Record<string, unknown> {
  if (!npgIssueAdapterOverridesAllowed(env)) return {};
  return Object.fromEntries(
    Object.entries(adapterConfig).filter(([key]) => !isNpgSensitiveOverrideKey(key)),
  );
}

/** True when the value would store a non-empty override. null and {} clear or leave it. */
export function hasNonEmptyIssueAdapterOverrides(value: unknown): boolean {
  if (value === undefined || value === null) return false;
  if (!isPlainRecord(value)) return true;
  return Object.entries(value).some(([key, inner]) => {
    if (inner === undefined || inner === null) return false;
    if (key === "adapterConfig" && isPlainRecord(inner)) return Object.keys(inner).length > 0;
    return true;
  });
}

/**
 * Paths of issue run-configuration fields in a create/update body that an
 * agent actor may not set. Empty when the body sets none of them.
 */
export function collectNpgIssueRunConfigPaths(input: {
  assigneeAdapterOverrides?: unknown;
  executionWorkspaceSettings?: unknown;
}): string[] {
  const paths: string[] = [];
  if (hasNonEmptyIssueAdapterOverrides(input.assigneeAdapterOverrides)) {
    paths.push("assigneeAdapterOverrides");
  }
  const settings = input.executionWorkspaceSettings;
  if (isPlainRecord(settings) && settings.environmentId !== undefined && settings.environmentId !== null) {
    paths.push("executionWorkspaceSettings.environmentId");
  }
  return paths;
}

/** Plugins act for no board user: refuse issue run configuration from them. */
export function assertNoNpgPluginIssueRunConfig(input: Record<string, unknown>): void {
  const paths = collectNpgIssueRunConfigPaths(input);
  if (paths.length === 0) return;
  throw new Error(`Plugins cannot set issue run configuration (${paths.join(", ")}).`);
}

/** Agent self-management fields an agent actor may not change (PATCH /agents/:id). */
export const NPG_AGENT_PROTECTED_PATCH_KEYS: readonly string[] = [
  "adapterType",
  "adapterConfig",
  "runtimeConfig",
  "runtimeSettings",
  "runner",
  "defaultEnvironmentId",
  "role",
  "permissions",
  "replaceAdapterConfig",
  "applyStoredClaudeLogin",
];

export function collectNpgAgentProtectedPatchKeys(body: unknown): string[] {
  if (!isPlainRecord(body)) return [];
  return NPG_AGENT_PROTECTED_PATCH_KEYS.filter((key) =>
    Object.prototype.hasOwnProperty.call(body, key) && body[key] !== undefined,
  );
}
